import React, { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
import {
  Camera,
  ChevronDown,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  Eye,
  EyeOff,
  FolderTree,
  GitBranch,
  Layers,
  Maximize2,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  ShieldAlert,
  Users,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type {
  ADNode,
  GraphFocusRequest,
  NodeType,
  RiskFinding,
} from '../types/snapshot';
import type { ADGraphEngine } from '../engine/graphEngine';
import { getEdgeMeta, isDangerousAclEdge, isDelegationEdge } from '../engine/edgeMeta';
import { NODE_STYLE_META, NodeTypeIcon, shortNodeName } from './uiTheme';
import { NodeInspector } from './NodeInspector';

function svgDataUri(pathMarkup: string): string {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${pathMarkup}</svg>`;
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
}

const NODE_ICONS: Record<string, string> = {
  User: svgDataUri('<circle cx="12" cy="8" r="4"/><path d="M20 21a8 8 0 0 0-16 0"/>'),
  Group: svgDataUri(
    '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="3.5"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a3.5 3.5 0 0 1 0 6.75"/>',
  ),
  Computer: svgDataUri(
    '<rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/>',
  ),
  DC: svgDataUri(
    '<rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><line x1="7" y1="6.5" x2="7.01" y2="6.5"/><line x1="7" y1="17.5" x2="7.01" y2="17.5"/>',
  ),
  Domain: svgDataUri(
    '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18"/><path d="M12 3a14 14 0 0 0 0 18"/>',
  ),
  OU: svgDataUri(
    '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M9 7h1"/><path d="M14 7h1"/><path d="M9 11h1"/><path d="M14 11h1"/><path d="M9 15h6"/>',
  ),
  GPO: svgDataUri(
    '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="9" y1="13" x2="15" y2="13"/><line x1="9" y1="17" x2="13" y2="17"/>',
  ),
  Trust: svgDataUri(
    '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
  ),
};

const NODE_SHAPES: Record<NodeType, string> = {
  User: 'ellipse',
  Group: 'hexagon',
  Computer: 'round-rectangle',
  Domain: 'octagon',
  OU: 'barrel',
  GPO: 'cut-rectangle',
  Trust: 'diamond',
};

type Perspective = 'org' | 'groups';
type GlobalLayout = 'groupedMap' | 'bilateral' | 'radial';

interface ContainerGroup {
  id: string;
  label: string;
  type: NodeType;
  isVirtual: boolean;
  tier0: boolean;
  riskScore: number;
  children: string[];
}

interface GlobalModel {
  rootId: string;
  rootGpos: string[];
  trusts: string[];
  containers: ContainerGroup[];
  parentByChild: Map<string, string>;
}

interface GlobalExplorerViewProps {
  engine: ADGraphEngine;
  nodeRiskMap: Map<string, RiskFinding[]>;
  onFocusGraph: (req: GraphFocusRequest) => void;
}

const VIRTUAL_BUILTIN_ID = '__VIRTUAL_DEFAULT_CONTAINERS__';
const VIRTUAL_UNGROUPED_ID = '__VIRTUAL_UNGROUPED__';

function riskPriority(node: ADNode | undefined, nodeRiskMap: Map<string, RiskFinding[]>): number {
  if (!node) return 0;
  const risks = nodeRiskMap.get(node.id) || [];
  let score = 0;
  if (node.tier0) score += 1000;
  if (risks.some((r) => r.severity === 'critical')) score += 500;
  if (risks.some((r) => r.severity === 'high')) score += 200;
  score += risks.length * 25;
  if (node.properties?.isDC) score += 300;
  if (!node.enabled) score -= 10;
  return score;
}

/**
 * Build a unified 2-level Container Model covering ALL AD entities:
 *  - Domain Root + Root GPOs + Trusts at the top boundary
 *  - Containers (OUs + Default Containers in 'org' mode; Security Groups in 'groups' mode)
 *  - Every User / Computer / Group / GPO cleanly assigned to its container, sorted by Tier-0 & risk
 */
function buildGlobalModel(
  engine: ADGraphEngine,
  perspective: Perspective,
  nodeRiskMap: Map<string, RiskFinding[]>,
): GlobalModel {
  const domainNode =
    engine.snapshot.nodes.find((n) => n.type === 'Domain') || engine.snapshot.nodes[0];
  const rootId = domainNode?.id || '';
  const trusts: string[] = [];
  const rootGpos: string[] = [];
  const parentByChild = new Map<string, string>();
  const containerChildren = new Map<string, string[]>();

  const addToContainer = (cid: string, childId: string) => {
    if (!cid || !childId || cid === childId) return;
    if (parentByChild.has(childId)) return;
    parentByChild.set(childId, cid);
    const list = containerChildren.get(cid) || [];
    list.push(childId);
    containerChildren.set(cid, list);
  };

  for (const n of engine.snapshot.nodes) {
    if (n.type === 'Trust') {
      trusts.push(n.id);
      parentByChild.set(n.id, rootId);
    }
  }

  const containerIds: string[] = [];

  if (perspective === 'org') {
    // OUs are primary containers
    const ous = engine.snapshot.nodes.filter((n) => n.type === 'OU');
    const ouIdSet = new Set(ous.map((o) => o.id));
    ous.forEach((o) => {
      containerIds.push(o.id);
      containerChildren.set(o.id, []);
      parentByChild.set(o.id, rootId);
    });

    // Assign entities contained in an OU (walking up nested OUs to top-level OU container)
    const directParent = new Map<string, string>();
    for (const e of engine.snapshot.edges) {
      if (e.type === 'Contains') {
        directParent.set(e.target, e.source);
      }
    }

    const resolveTopOu = (id: string): string | null => {
      let curr = directParent.get(id);
      const seen = new Set<string>([id]);
      let foundOu: string | null = null;
      while (curr && !seen.has(curr)) {
        seen.add(curr);
        if (ouIdSet.has(curr)) foundOu = curr;
        curr = directParent.get(curr);
      }
      return foundOu;
    };

    // Assign GPOs linked to OUs into that OU, or Domain-linked GPOs into rootGpos
    const assignedGpos = new Set<string>();
    for (const e of engine.snapshot.edges) {
      if (e.type !== 'GPLink') continue;
      if (ouIdSet.has(e.target)) {
        addToContainer(e.target, e.source);
        assignedGpos.add(e.source);
      } else if (e.target === rootId && !assignedGpos.has(e.source)) {
        rootGpos.push(e.source);
        parentByChild.set(e.source, rootId);
        assignedGpos.add(e.source);
      }
    }
    for (const n of engine.snapshot.nodes) {
      if (n.type === 'GPO' && !assignedGpos.has(n.id)) {
        rootGpos.push(n.id);
        parentByChild.set(n.id, rootId);
      }
    }

    // Assign Users, Computers, Groups to their OU or Builtin/Default container
    const defaultOrphans: string[] = [];
    for (const n of engine.snapshot.nodes) {
      if (n.id === rootId || n.type === 'OU' || n.type === 'GPO' || n.type === 'Trust') continue;
      const topOu = resolveTopOu(n.id);
      if (topOu) {
        addToContainer(topOu, n.id);
      } else {
        defaultOrphans.push(n.id);
      }
    }

    if (defaultOrphans.length > 0) {
      containerIds.push(VIRTUAL_BUILTIN_ID);
      containerChildren.set(VIRTUAL_BUILTIN_ID, []);
      parentByChild.set(VIRTUAL_BUILTIN_ID, rootId);
      for (const oid of defaultOrphans) addToContainer(VIRTUAL_BUILTIN_ID, oid);
    }
  } else {
    // Groups perspective: Security Groups are containers
    for (const n of engine.snapshot.nodes) {
      if (n.type === 'GPO') {
        rootGpos.push(n.id);
        parentByChild.set(n.id, rootId);
      }
    }

    const groups = engine.snapshot.nodes
      .filter((n) => n.type === 'Group')
      .sort(
        (a, b) =>
          riskPriority(b, nodeRiskMap) - riskPriority(a, nodeRiskMap) ||
          a.name.localeCompare(b.name),
      );
    for (const g of groups) {
      containerIds.push(g.id);
      containerChildren.set(g.id, []);
      parentByChild.set(g.id, rootId);
    }

    // Attach direct members (explicit memberships first before primaryGroupID)
    for (const g of groups) {
      const inMembers = engine
        .getInEdges(g.id)
        .filter((e) => e.type === 'MemberOf')
        .sort(
          (a, b) =>
            Number(Boolean(a.properties.primaryGroup)) -
            Number(Boolean(b.properties.primaryGroup)),
        );
      for (const e of inMembers) {
        const member = engine.getNode(e.source);
        if (!member || member.type === 'Group') continue;
        addToContainer(g.id, member.id);
      }
    }

    const rest: string[] = [];
    for (const n of engine.snapshot.nodes) {
      if (
        n.id === rootId ||
        n.type === 'Group' ||
        n.type === 'Trust' ||
        n.type === 'GPO' ||
        parentByChild.has(n.id)
      ) {
        continue;
      }
      rest.push(n.id);
    }
    if (rest.length > 0) {
      containerIds.push(VIRTUAL_UNGROUPED_ID);
      containerChildren.set(VIRTUAL_UNGROUPED_ID, []);
      parentByChild.set(VIRTUAL_UNGROUPED_ID, rootId);
      for (const r of rest) addToContainer(VIRTUAL_UNGROUPED_ID, r);
    }
  }

  const typeOrder: Record<string, number> = {
    GPO: 0,
    Group: 1,
    Computer: 2,
    User: 3,
    OU: 4,
  };

  const containers: ContainerGroup[] = containerIds.map((cid) => {
    const kids = (containerChildren.get(cid) || []).slice().sort((a, b) => {
      const na = engine.getNode(a);
      const nb = engine.getNode(b);
      const diff = riskPriority(nb, nodeRiskMap) - riskPriority(na, nodeRiskMap);
      if (diff !== 0) return diff;
      const td = (typeOrder[na?.type || 'User'] ?? 9) - (typeOrder[nb?.type || 'User'] ?? 9);
      if (td !== 0) return td;
      return (na?.name || a).localeCompare(nb?.name || b);
    });

    if (cid === VIRTUAL_BUILTIN_ID) {
      return {
        id: cid,
        label: 'Builtin & 默认容器',
        type: 'OU',
        isVirtual: true,
        tier0: kids.some((k) => engine.getNode(k)?.tier0),
        riskScore: kids.reduce((s, k) => s + riskPriority(engine.getNode(k), nodeRiskMap), 0),
        children: kids,
      };
    }
    if (cid === VIRTUAL_UNGROUPED_ID) {
      return {
        id: cid,
        label: '未分组实体与 OU',
        type: 'OU',
        isVirtual: true,
        tier0: false,
        riskScore: 0,
        children: kids,
      };
    }
    const n = engine.getNode(cid)!;
    return {
      id: cid,
      label: shortNodeName(n),
      type: n.type,
      isVirtual: false,
      tier0: n.tier0,
      riskScore:
        riskPriority(n, nodeRiskMap) +
        kids.reduce((s, k) => s + riskPriority(engine.getNode(k), nodeRiskMap), 0),
      children: kids,
    };
  });

  // Sort containers: Tier-0 & highest-risk containers first, empty/mass default groups last
  containers.sort((a, b) => {
    const aEmpty = a.children.length === 0 ? 1 : 0;
    const bEmpty = b.children.length === 0 ? 1 : 0;
    if (aEmpty !== bEmpty) return aEmpty - bEmpty;
    if (a.tier0 !== b.tier0) return a.tier0 ? -1 : 1;
    return b.riskScore - a.riskScore || a.label.localeCompare(b.label);
  });

  return { rootId, rootGpos, trusts, containers, parentByChild };
}

export function GlobalExplorerView({
  engine,
  nodeRiskMap,
  onFocusGraph,
}: GlobalExplorerViewProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);

  const [perspective, setPerspective] = useState<Perspective>('org');
  const [layoutMode, setLayoutMode] = useState<GlobalLayout>('groupedMap');
  const [bucketLimit, setBucketLimit] = useState<number>(4);
  const [overlayRiskEdges, setOverlayRiskEdges] = useState<boolean>(true);
  const [riskOnlyHighlight, setRiskOnlyHighlight] = useState<boolean>(false);
  const [showOutline, setShowOutline] = useState<boolean>(true);
  const [outlineSearch, setOutlineSearch] = useState<string>('');

  const [typeEnabled, setTypeEnabled] = useState<Record<NodeType, boolean>>({
    Domain: true,
    OU: true,
    GPO: true,
    Trust: true,
    Group: true,
    Computer: true,
    User: true,
  });

  // Expanded container IDs (OUs or Groups)
  const [expandedContainers, setExpandedContainers] = useState<Set<string>>(new Set());
  // Per-container-and-type overflow expansion overrides
  const [bucketOverrides, setBucketOverrides] = useState<Record<string, number>>({});

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  const model = useMemo(
    () => buildGlobalModel(engine, perspective, nodeRiskMap),
    [engine, perspective, nodeRiskMap],
  );

  // Sensible default expansion: expand up to 8 highest-priority non-empty containers
  // (skipping Domain Users / Domain Computers mass groups in group mode)
  const computeDefaultExpanded = () => {
    const next = new Set<string>();
    let expandedCount = 0;
    for (const c of model.containers) {
      if (c.children.length === 0) continue;
      const node = engine.getNode(c.id);
      const sid = node?.sid || '';
      if (perspective === 'groups' && (sid.endsWith('-513') || sid.endsWith('-515'))) {
        continue;
      }
      if (expandedCount < 8) {
        next.add(c.id);
        expandedCount++;
      }
    }
    return next;
  };

  useEffect(() => {
    setExpandedContainers(computeDefaultExpanded());
    setBucketOverrides({});
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
  }, [engine, perspective]);

  const toggleContainer = (id: string) => {
    setExpandedContainers((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const expandSkeletonOnly = () => {
    setExpandedContainers(new Set());
    setBucketOverrides({});
  };

  const expandRecommended = () => {
    setExpandedContainers(computeDefaultExpanded());
    setBucketOverrides({});
  };

  const expandAllContainers = () => {
    setExpandedContainers(
      new Set(model.containers.filter((c) => c.children.length > 0).map((c) => c.id)),
    );
    setBucketOverrides({});
  };

  // Build Cytoscape elements (using Compound Parent Container Boxes in groupedMap mode!)
  const { cyElements, stats, containerChildOrder } = useMemo(() => {
    const elements: ElementDefinition[] = [];
    const visibleRealNodeIds = new Set<string>();
    const containerChildOrder = new Map<string, string[]>();
    let hiddenCount = 0;
    let overlayEdgeCount = 0;

    const useCompound = layoutMode === 'groupedMap';

    const makeRealNodeData = (
      n: ADNode,
      extra?: Partial<Record<string, any>>,
    ): Record<string, any> => {
      const risks = nodeRiskMap.get(n.id) || [];
      const hasCritical = risks.some((r) => r.severity === 'critical');
      const hasRisk = risks.length > 0;
      const iconKey = n.type === 'Computer' && n.properties.isDC ? 'DC' : n.type;
      return {
        id: n.id,
        label: shortNodeName(n),
        nodeType: n.type,
        color: NODE_STYLE_META[n.type].color,
        shape: NODE_SHAPES[n.type] || 'ellipse',
        icon: NODE_ICONS[iconKey] || NODE_ICONS.User,
        tier0: n.tier0 ? 'yes' : 'no',
        enabled: n.enabled ? 'yes' : 'no',
        riskLevel: hasCritical ? 'critical' : hasRisk ? 'high' : 'none',
        dimByFilter:
          riskOnlyHighlight && !hasRisk && !n.tier0 && n.type !== 'Domain' && n.type !== 'OU'
            ? 'yes'
            : 'no',
        isVirtual: 'no',
        isCluster: 'no',
        isCollapsePill: 'no',
        isCompoundBox: 'no',
        ...extra,
      };
    };

    // 1. Domain Root
    const rootNode = engine.getNode(model.rootId);
    if (rootNode) {
      visibleRealNodeIds.add(rootNode.id);
      elements.push({ group: 'nodes', data: makeRealNodeData(rootNode) });
    }

    // 2. Root GPOs & Trusts flanking Domain Root
    if (typeEnabled.GPO) {
      for (const gid of model.rootGpos) {
        const g = engine.getNode(gid);
        if (!g) continue;
        visibleRealNodeIds.add(g.id);
        elements.push({ group: 'nodes', data: makeRealNodeData(g) });
        if (rootNode) {
          elements.push({
            group: 'edges',
            data: {
              id: `struct_gpo_${g.id}`,
              source: g.id,
              target: rootNode.id,
              label: 'GPLink',
              kind: 'gpo',
              color: '#ec4899',
            },
          });
        }
      }
    }

    if (typeEnabled.Trust) {
      for (const tid of model.trusts) {
        const t = engine.getNode(tid);
        if (!t) continue;
        visibleRealNodeIds.add(t.id);
        elements.push({ group: 'nodes', data: makeRealNodeData(t) });
        if (rootNode) {
          elements.push({
            group: 'edges',
            data: {
              id: `struct_trust_${t.id}`,
              source: rootNode.id,
              target: t.id,
              label: 'Trusts',
              kind: 'trust',
              color: '#14b8a6',
            },
          });
        }
      }
    }

    // 3. Containers & their Children (with smart per-type truncation!)
    for (const c of model.containers) {
      if (!c.isVirtual && !typeEnabled[c.type]) continue;

      const filteredChildren = c.children.filter((cid) => {
        const n = engine.getNode(cid);
        return n ? typeEnabled[n.type] : false;
      });

      const isExpanded = expandedContainers.has(c.id) && filteredChildren.length > 0;
      const cNode = c.isVirtual ? undefined : engine.getNode(c.id);
      if (cNode) visibleRealNodeIds.add(cNode.id);

      const headerBadge =
        filteredChildren.length === 0
          ? ''
          : isExpanded
            ? ` (${filteredChildren.length})`
            : ` [+${filteredChildren.length}]`;

      if (cNode) {
        elements.push({
          group: 'nodes',
          data: makeRealNodeData(cNode, {
            label: `${c.label}${headerBadge}`,
            isCompoundBox: useCompound && isExpanded ? 'yes' : 'no',
            collapsed: !isExpanded && filteredChildren.length > 0 ? 'yes' : 'no',
            borderAccent: c.tier0 ? '#fbbf24' : NODE_STYLE_META[c.type].color,
          }),
        });
      } else {
        elements.push({
          group: 'nodes',
          data: {
            id: c.id,
            label: `${c.label}${headerBadge}`,
            nodeType: 'OU',
            color: '#475569',
            shape: 'round-rectangle',
            icon: NODE_ICONS.OU,
            tier0: c.tier0 ? 'yes' : 'no',
            enabled: 'yes',
            riskLevel: 'none',
            isVirtual: 'yes',
            isCluster: 'no',
            isCollapsePill: 'no',
            isCompoundBox: useCompound && isExpanded ? 'yes' : 'no',
            collapsed: !isExpanded && filteredChildren.length > 0 ? 'yes' : 'no',
            borderAccent: c.tier0 ? '#fbbf24' : '#64748b',
          },
        });
      }

      // Connect Domain -> Container in non-compound modes (or subtle top connector in groupedMap)
      if (rootNode) {
        elements.push({
          group: 'edges',
          data: {
            id: `struct_root_${c.id}`,
            source: rootNode.id,
            target: c.id,
            label: '',
            kind: useCompound ? 'containerLink' : 'tree',
            color: '#334155',
          },
        });
      }

      if (!isExpanded) {
        hiddenCount += filteredChildren.length;
        containerChildOrder.set(c.id, []);
        continue;
      }

      // Group children by NodeType so "+N 域用户" / "+N 计算机" fold pills are crystal clear!
      const byType = new Map<NodeType, string[]>();
      for (const kid of filteredChildren) {
        const kn = engine.getNode(kid);
        if (!kn) continue;
        const arr = byType.get(kn.type) || [];
        arr.push(kid);
        byType.set(kn.type, arr);
      }

      const placedInBox: string[] = [];

      for (const [childType, kids] of byType.entries()) {
        const bKey = `${c.id}::${childType}`;
        const effLimit =
          bucketOverrides[bKey] ?? (bucketLimit === 0 ? Infinity : bucketLimit);
        const shown = kids.slice(0, effLimit);
        const remaining = kids.length - shown.length;

        for (const kid of shown) {
          const kn = engine.getNode(kid);
          if (!kn) continue;
          visibleRealNodeIds.add(kn.id);
          placedInBox.push(kn.id);
          elements.push({
            group: 'nodes',
            data: makeRealNodeData(kn, useCompound ? { parent: c.id } : undefined),
          });
          if (!useCompound) {
            elements.push({
              group: 'edges',
              data: {
                id: `struct_${c.id}_${kn.id}`,
                source: c.id,
                target: kn.id,
                label: kn.type === 'GPO' ? 'GPLink' : '',
                kind: kn.type === 'GPO' ? 'gpo' : 'tree',
                color: kn.type === 'GPO' ? '#ec4899' : '#334155',
              },
            });
          }
        }

        if (remaining > 0) {
          hiddenCount += remaining;
          const clusterId = `__CLUSTER__::${bKey}`;
          const typeLabel = NODE_STYLE_META[childType].label.replace(/ \(.*\)/, '');
          const remRisks = kids
            .slice(effLimit)
            .filter((k) => (nodeRiskMap.get(k)?.length || 0) > 0).length;
          placedInBox.push(clusterId);
          elements.push({
            group: 'nodes',
            data: {
              id: clusterId,
              ...(useCompound ? { parent: c.id } : {}),
              label: `+${remaining} ${typeLabel}${remRisks > 0 ? ` · ${remRisks}风险` : ''} ▸`,
              isCluster: 'yes',
              isCollapsePill: 'no',
              isVirtual: 'no',
              isCompoundBox: 'no',
              bucketKey: bKey,
              currentShown: shown.length,
              totalCount: kids.length,
              color: NODE_STYLE_META[childType].color,
              shape: 'round-rectangle',
            },
          });
          if (!useCompound) {
            elements.push({
              group: 'edges',
              data: {
                id: `struct_${c.id}_${clusterId}`,
                source: c.id,
                target: clusterId,
                label: '',
                kind: 'cluster',
                color: '#475569',
              },
            });
          }
        } else if (bucketOverrides[bKey] && kids.length > bucketLimit && bucketLimit > 0) {
          const collapseId = `__COLLAPSE__::${bKey}`;
          const typeLabel = NODE_STYLE_META[childType].label.replace(/ \(.*\)/, '');
          placedInBox.push(collapseId);
          elements.push({
            group: 'nodes',
            data: {
              id: collapseId,
              ...(useCompound ? { parent: c.id } : {}),
              label: `▴ 收起 ${typeLabel}`,
              isCluster: 'no',
              isCollapsePill: 'yes',
              isVirtual: 'no',
              isCompoundBox: 'no',
              bucketKey: bKey,
              color: '#64748b',
              shape: 'round-rectangle',
            },
          });
          if (!useCompound) {
            elements.push({
              group: 'edges',
              data: {
                id: `struct_${c.id}_${collapseId}`,
                source: c.id,
                target: collapseId,
                label: '',
                kind: 'cluster',
                color: '#334155',
              },
            });
          }
        }
      }

      containerChildOrder.set(c.id, placedInBox);
    }

    // 4. Optional Cross-Container Risk Overlay Edges (ACL & Delegation!)
    if (overlayRiskEdges) {
      for (const e of engine.snapshot.edges) {
        if (!isDangerousAclEdge(e.type) && !isDelegationEdge(e.type)) continue;
        if (e.type === 'Owns') continue;
        if (!visibleRealNodeIds.has(e.source) || !visibleRealNodeIds.has(e.target)) continue;
        const meta = getEdgeMeta(e.type);
        overlayEdgeCount++;
        elements.push({
          group: 'edges',
          data: {
            id: e.id,
            source: e.source,
            target: e.target,
            label: e.type,
            kind: isDelegationEdge(e.type) ? 'delegation' : 'acl',
            color: meta.color,
          },
        });
      }
    }

    return {
      cyElements: elements,
      containerChildOrder,
      stats: {
        visibleReal: visibleRealNodeIds.size,
        totalReal: engine.snapshot.nodes.length,
        hiddenCount,
        overlayEdgeCount,
      },
    };
  }, [
    engine,
    model,
    expandedContainers,
    bucketLimit,
    bucketOverrides,
    typeEnabled,
    overlayRiskEdges,
    riskOnlyHighlight,
    nodeRiskMap,
    layoutMode,
  ]);

  const getStylesheet = (): any[] => [
    {
      selector: 'node',
      style: {
        shape: 'data(shape)',
        width: 40,
        height: 40,
        'background-color': 'data(color)',
        'background-image': 'data(icon)',
        'background-fit': 'none',
        'background-width': '52%',
        'background-height': '52%',
        'border-width': 2.5,
        'border-color': '#0b1120',
        label: 'data(label)',
        color: '#e2e8f0',
        'font-size': 10.5,
        'font-weight': 600,
        'font-family': 'Inter, PingFang SC, Microsoft YaHei, sans-serif',
        'text-valign': 'bottom',
        'text-halign': 'center',
        'text-margin-y': 6,
        'text-background-color': '#090d16',
        'text-background-opacity': 0.88,
        'text-background-padding': '2.5px',
        'text-background-shape': 'roundrectangle',
        'text-max-width': '125px',
        'text-wrap': 'ellipsis',
      },
    },
    {
      selector: 'node[nodeType = "Domain"]',
      style: { width: 56, height: 56, 'font-size': 12.5 },
    },
    // Expanded Compound Container Box (OU / Security Group Card!)
    {
      selector: 'node[isCompoundBox = "yes"]',
      style: {
        shape: 'round-rectangle',
        'background-color': '#0e1729',
        'background-opacity': 0.86,
        'background-image': 'none',
        'border-width': 1.8,
        'border-style': 'solid',
        'border-color': 'data(borderAccent)',
        'border-opacity': 0.55,
        padding: '28px',
        'text-valign': 'top',
        'text-halign': 'center',
        'text-margin-y': -10,
        'font-size': 12,
        'font-weight': 700,
        color: '#f8fafc',
        'text-background-color': '#0f1c34',
        'text-background-opacity': 1,
        'text-background-padding': '5px',
        'text-background-shape': 'roundrectangle',
        'text-border-width': 1,
        'text-border-color': 'data(borderAccent)',
        'text-border-opacity': 0.55,
        'text-max-width': '240px',
      },
    },
    {
      selector: 'node[tier0 = "yes"][isCompoundBox = "no"]',
      style: {
        'border-width': 3.5,
        'border-color': '#fbbf24',
        'outline-width': 3.5,
        'outline-color': '#fbbf24',
        'outline-opacity': 0.25,
        'outline-offset': 2,
      },
    },
    {
      selector: 'node[riskLevel = "critical"][tier0 = "no"][isCompoundBox = "no"]',
      style: {
        'border-width': 3,
        'border-color': '#f43f5e',
        'outline-width': 3,
        'outline-color': '#f43f5e',
        'outline-opacity': 0.24,
        'outline-offset': 2,
      },
    },
    {
      selector: 'node[collapsed = "yes"]',
      style: {
        width: 52,
        height: 46,
        'border-style': 'double',
        'border-width': 4,
        'border-color': '#38bdf8',
      },
    },
    {
      selector: 'node[enabled = "no"][isCompoundBox = "no"]',
      style: {
        'background-opacity': 0.48,
        'border-style': 'dashed',
        'border-color': '#94a3b8',
      },
    },
    {
      selector: 'node[dimByFilter = "yes"][isCompoundBox = "no"]',
      style: { opacity: 0.2 },
    },
    {
      selector: 'node[isCluster = "yes"]',
      style: {
        shape: 'round-rectangle',
        width: 122,
        height: 30,
        'background-color': '#111e38',
        'background-image': 'none',
        'border-width': 1.5,
        'border-style': 'dashed',
        'border-color': 'data(color)',
        color: '#bae6fd',
        'font-size': 10.5,
        'font-weight': 600,
        'text-valign': 'center',
        'text-halign': 'center',
        'text-margin-y': 0,
        'text-background-opacity': 0,
        'text-max-width': '116px',
      },
    },
    {
      selector: 'node[isCollapsePill = "yes"]',
      style: {
        shape: 'round-rectangle',
        width: 96,
        height: 26,
        'background-color': '#0f172a',
        'background-image': 'none',
        'border-width': 1,
        'border-color': '#475569',
        color: '#94a3b8',
        'font-size': 10,
        'text-valign': 'center',
        'text-halign': 'center',
        'text-margin-y': 0,
        'text-background-opacity': 0,
      },
    },
    {
      selector: 'edge[kind = "containerLink"]',
      style: {
        width: 1.2,
        'line-color': '#334155',
        'target-arrow-color': '#475569',
        'target-arrow-shape': 'triangle',
        'arrow-scale': 0.65,
        'curve-style': 'bezier',
        opacity: 0.26,
        'z-index': 1,
      },
    },
    {
      selector: 'edge[kind = "tree"]',
      style: {
        width: 1.4,
        'line-color': '#334155',
        'target-arrow-color': '#475569',
        'target-arrow-shape': 'triangle',
        'arrow-scale': 0.7,
        'curve-style': 'bezier',
        opacity: 0.7,
      },
    },
    {
      selector: 'edge[kind = "cluster"]',
      style: {
        width: 1.3,
        'line-color': '#475569',
        'line-style': 'dashed',
        'curve-style': 'bezier',
        opacity: 0.7,
      },
    },
    {
      selector: 'edge[kind = "gpo"], edge[kind = "trust"]',
      style: {
        width: 2,
        'line-color': 'data(color)',
        'target-arrow-color': 'data(color)',
        'target-arrow-shape': 'triangle',
        'line-style': 'dashed',
        'curve-style': 'bezier',
        label: 'data(label)',
        color: 'data(color)',
        'font-size': 9.5,
        'font-weight': 600,
        'text-background-color': '#090d16',
        'text-background-opacity': 0.9,
        'text-background-padding': '2.5px',
      },
    },
    {
      selector: 'edge[kind = "acl"], edge[kind = "delegation"]',
      style: {
        width: 2.4,
        'line-color': 'data(color)',
        'target-arrow-color': 'data(color)',
        'target-arrow-shape': 'triangle',
        'arrow-scale': 1.05,
        'curve-style': 'unbundled-bezier',
        'control-point-distances': 48,
        'control-point-weights': 0.5,
        'line-style': 'dashed',
        'line-dash-pattern': [6, 3],
        label: 'data(label)',
        color: '#fda4af',
        'font-size': 9.5,
        'font-weight': 700,
        'font-family': 'JetBrains Mono, ui-monospace, monospace',
        'text-rotation': 'autorotate',
        'text-background-color': '#090d16',
        'text-background-opacity': 0.92,
        'text-background-padding': '2.5px',
        'text-border-width': 0.8,
        'text-border-color': 'data(color)',
        'text-border-opacity': 0.55,
        'z-index': 25,
      },
    },
    {
      selector: 'node:selected[isCompoundBox = "no"]',
      style: {
        'border-width': 4,
        'border-color': '#38bdf8',
        'outline-width': 5,
        'outline-color': '#38bdf8',
        'outline-opacity': 0.35,
        'outline-offset': 3,
      },
    },
    {
      selector: 'node:selected[isCompoundBox = "yes"]',
      style: {
        'border-width': 2.5,
        'border-color': '#38bdf8',
        'border-opacity': 0.95,
      },
    },
    {
      selector: '.dimmed',
      style: { opacity: 0.14 },
    },
  ];

  // Deterministic, ultra-clean widescreen layout engine for all 3 global modes!
  const applyGlobalLayout = (cy: Core, mode: GlobalLayout) => {
    if (cy.nodes().length === 0) return;

    if (mode === 'groupedMap') {
      const cellW = 148;
      const cellH = 92;
      const boxPadX = 34;
      const boxPadY = 34;
      const gapX = 68;
      const gapY = 76;

      // Measure every visible container's required width & height
      const visibleContainers = model.containers.filter((c) => cy.getElementById(c.id).length > 0);

      interface BoxSpec {
        id: string;
        kids: string[];
        innerCols: number;
        w: number;
        h: number;
      }

      const specs: BoxSpec[] = visibleContainers.map((c) => {
        const kids = (containerChildOrder.get(c.id) || []).filter(
          (kid) => cy.getElementById(kid).length > 0,
        );
        if (kids.length === 0) {
          return { id: c.id, kids: [], innerCols: 1, w: 170, h: 100 };
        }
        const innerCols = kids.length <= 2 ? kids.length : kids.length <= 6 ? 2 : 3;
        const innerRows = Math.ceil(kids.length / innerCols);
        return {
          id: c.id,
          kids,
          innerCols,
          w: innerCols * cellW + boxPadX * 2,
          h: innerRows * cellH + boxPadY * 2,
        };
      });

      // Arrange container boxes in a balanced widescreen shelf grid (up to 4 columns so 7~8 OUs sit in 2 crisp rows!)
      const cols = specs.length <= 4 ? Math.max(1, specs.length) : 4;
      const rows: BoxSpec[][] = [];
      for (let i = 0; i < specs.length; i += cols) {
        rows.push(specs.slice(i, i + cols));
      }

      const rowWidths = rows.map(
        (row) => row.reduce((acc, b) => acc + b.w, 0) + Math.max(0, row.length - 1) * gapX,
      );
      const maxRowW = Math.max(600, ...rowWidths);
      const centerX = maxRowW / 2;

      cy.batch(() => {
        // Top Header Row: Root GPOs (left) — Domain (center) — Trusts (right)
        const headerY = 0;
        const rootEl = cy.getElementById(model.rootId);
        if (rootEl.length > 0) rootEl.position({ x: centerX, y: headerY });

        const visibleGpos = model.rootGpos.filter((id) => cy.getElementById(id).length > 0);
        visibleGpos.forEach((gid, idx) => {
          cy.getElementById(gid).position({ x: centerX - 210 - idx * 170, y: headerY });
        });

        const visibleTrusts = model.trusts.filter((id) => cy.getElementById(id).length > 0);
        visibleTrusts.forEach((tid, idx) => {
          cy.getElementById(tid).position({ x: centerX + 210 + idx * 170, y: headerY });
        });

        // Container Boxes below Header Row
        let cursorY = 170;
        for (let rIdx = 0; rIdx < rows.length; rIdx++) {
          const row = rows[rIdx];
          const rowW = rowWidths[rIdx];
          const rowH = Math.max(...row.map((b) => b.h));
          let cursorX = (maxRowW - rowW) / 2;

          for (const box of row) {
            if (box.kids.length === 0) {
              cy.getElementById(box.id).position({
                x: cursorX + box.w / 2,
                y: cursorY + 55,
              });
            } else {
              box.kids.forEach((kid, idx) => {
                const col = idx % box.innerCols;
                const rr = Math.floor(idx / box.innerCols);
                const px = cursorX + boxPadX + col * cellW + cellW / 2;
                const py = cursorY + boxPadY + rr * cellH + cellH / 2;
                cy.getElementById(kid).position({ x: px, y: py });
              });
            }
            cursorX += box.w + gapX;
          }
          cursorY += rowH + gapY;
        }
      });

      cy.fit(undefined, 68);
      if (cy.zoom() > 1.05) {
        cy.zoom({ level: 1.05, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
      }
      cy.panBy({ x: 0, y: 16 });
      return;
    }

    if (mode === 'bilateral') {
      // Bilateral Mindmap: Domain in center, containers split evenly LEFT & RIGHT!
      const visibleContainers = model.containers.filter((c) => cy.getElementById(c.id).length > 0);
      const leftContainers: typeof visibleContainers = [];
      const rightContainers: typeof visibleContainers = [];
      let leftWeight = 0;
      let rightWeight = 0;
      for (const c of visibleContainers) {
        const w = Math.max(1, (containerChildOrder.get(c.id) || []).length);
        if (leftWeight <= rightWeight) {
          leftContainers.push(c);
          leftWeight += w;
        } else {
          rightContainers.push(c);
          rightWeight += w;
        }
      }

      const leafStepY = 74;
      const groupGapY = 54;
      const containerOffsetX = 250;
      const leafOffsetX = 480;

      const placeSide = (list: typeof visibleContainers, dir: -1 | 1) => {
        const heights = list.map(
          (c) => Math.max(1, (containerChildOrder.get(c.id) || []).length) * leafStepY,
        );
        const totalH =
          heights.reduce((a, b) => a + b, 0) + Math.max(0, list.length - 1) * groupGapY;
        let y = -totalH / 2;
        list.forEach((c, idx) => {
          const kids = (containerChildOrder.get(c.id) || []).filter(
            (k) => cy.getElementById(k).length > 0,
          );
          const blockH = heights[idx];
          cy.getElementById(c.id).position({ x: dir * containerOffsetX, y: y + blockH / 2 });
          kids.forEach((kid, kIdx) => {
            cy.getElementById(kid).position({
              x: dir * leafOffsetX,
              y: y + kIdx * leafStepY + leafStepY / 2,
            });
          });
          y += blockH + groupGapY;
        });
      };

      cy.batch(() => {
        const rootEl = cy.getElementById(model.rootId);
        if (rootEl.length > 0) rootEl.position({ x: 0, y: 0 });
        model.rootGpos
          .filter((id) => cy.getElementById(id).length > 0)
          .forEach((id, i) => cy.getElementById(id).position({ x: -120 * (i + 1), y: -150 }));
        model.trusts
          .filter((id) => cy.getElementById(id).length > 0)
          .forEach((id, i) => cy.getElementById(id).position({ x: 120 * (i + 1), y: -150 }));
        placeSide(leftContainers, -1);
        placeSide(rightContainers, 1);
      });

      cy.fit(undefined, 76);
      return;
    }

    // Radial Sunburst Layout
    const structural = cy.elements(
      'node, edge[kind = "tree"], edge[kind = "cluster"], edge[kind = "gpo"], edge[kind = "trust"]',
    );
    structural
      .layout({
        name: 'concentric',
        padding: 76,
        minNodeSpacing: 52,
        animate: true,
        animationDuration: 340,
        concentric: (n: any) => {
          if (n.id() === model.rootId) return 100;
          if (model.parentByChild.get(n.id()) === model.rootId) return 60;
          return 25;
        },
        levelWidth: () => 15,
      } as any)
      .run();
  };

  // Mount & update Cytoscape
  useEffect(() => {
    if (!containerRef.current) return;

    if (!cyRef.current) {
      const cy = cytoscape({
        container: containerRef.current,
        elements: cyElements,
        style: getStylesheet(),
        minZoom: 0.15,
        maxZoom: 2.8,
        wheelSensitivity: 0.25,
      });

      cy.on('tap', 'node', (evt) => {
        const d = evt.target.data();
        if (d.isCluster === 'yes' && d.bucketKey) {
          const nextStep =
            d.totalCount - d.currentShown <= 12 ? Infinity : d.currentShown + 10;
          setBucketOverrides((prev) => ({ ...prev, [d.bucketKey]: nextStep }));
          return;
        }
        if (d.isCollapsePill === 'yes' && d.bucketKey) {
          setBucketOverrides((prev) => {
            const copy = { ...prev };
            delete copy[d.bucketKey];
            return copy;
          });
          return;
        }
        if (d.isVirtual === 'yes') {
          toggleContainer(evt.target.id());
          return;
        }

        const nid = evt.target.id();
        setSelectedNodeId(nid);
        setSelectedEdgeId(null);
        cy.elements().addClass('dimmed');
        const target = evt.target;
        target.removeClass('dimmed');
        target.closedNeighborhood().removeClass('dimmed');
        if (target.isParent()) {
          target.descendants().removeClass('dimmed');
        } else {
          target.ancestors().removeClass('dimmed');
        }
      });

      cy.on('dbltap', 'node', (evt) => {
        const nid = evt.target.id();
        const d = evt.target.data();
        if (d.isCluster === 'yes' || d.isCollapsePill === 'yes') return;
        const isContainer = model.containers.some((c) => c.id === nid && c.children.length > 0);
        if (isContainer) {
          toggleContainer(nid);
        }
      });

      cy.on('tap', 'edge', (evt) => {
        const d = evt.target.data();
        if (d.kind === 'acl' || d.kind === 'delegation') {
          setSelectedEdgeId(evt.target.id());
          setSelectedNodeId(null);
          cy.elements().addClass('dimmed');
          evt.target.removeClass('dimmed');
          evt.target.connectedNodes().removeClass('dimmed');
          evt.target.connectedNodes().ancestors().removeClass('dimmed');
        }
      });

      cy.on('tap', (evt) => {
        if (evt.target === cy) {
          cy.elements().removeClass('dimmed');
          setSelectedNodeId(null);
          setSelectedEdgeId(null);
        }
      });

      cyRef.current = cy;
      applyGlobalLayout(cy, layoutMode);
    } else {
      const cy = cyRef.current;
      cy.batch(() => {
        cy.elements().remove();
        cy.add(cyElements);
      });
      cy.elements().removeClass('dimmed');
      applyGlobalLayout(cy, layoutMode);
    }
  }, [cyElements]);

  useEffect(() => {
    return () => {
      cyRef.current?.destroy();
      cyRef.current = null;
    };
  }, []);

  const focusEntityFromOutline = (nodeId: string) => {
    const parentId = model.parentByChild.get(nodeId);
    const targetNode = engine.getNode(nodeId);
    if (parentId && parentId !== model.rootId) {
      setExpandedContainers((prev) => new Set([...prev, parentId]));
      if (targetNode) {
        const bKey = `${parentId}::${targetNode.type}`;
        setBucketOverrides((prev) => ({ ...prev, [bKey]: Infinity }));
      }
    }
    if (targetNode && !typeEnabled[targetNode.type]) {
      setTypeEnabled((prev) => ({ ...prev, [targetNode.type]: true }));
    }

    setSelectedNodeId(nodeId);
    setSelectedEdgeId(null);

    setTimeout(() => {
      const cy = cyRef.current;
      if (!cy) return;
      const el = cy.getElementById(nodeId);
      if (el.length > 0) {
        cy.elements().addClass('dimmed');
        el.removeClass('dimmed');
        el.closedNeighborhood().removeClass('dimmed');
        el.ancestors().removeClass('dimmed');
        if (el.isParent()) el.descendants().removeClass('dimmed');
        cy.animate({ center: { eles: el }, zoom: 1.15 }, { duration: 300 });
      }
    }, 120);
  };

  const handleExportPng = () => {
    const cy = cyRef.current;
    if (!cy) return;
    const png64 = cy.png({ bg: '#090d16', full: true, scale: 2 });
    const a = document.createElement('a');
    a.href = png64;
    a.download = `bloodog_global_${new Date().toISOString().slice(0, 10)}.png`;
    a.click();
  };

  const selectedContainer = selectedNodeId
    ? model.containers.find((c) => c.id === selectedNodeId)
    : undefined;
  const selectedIsExpanded = selectedContainer
    ? expandedContainers.has(selectedContainer.id)
    : false;

  const outlineQuery = outlineSearch.trim().toLowerCase();
  const entityFilterOrder: NodeType[] = ['OU', 'GPO', 'Trust', 'Group', 'Computer', 'User'];

  return (
    <div className="h-[calc(100vh-102px)] flex flex-col overflow-hidden">
      {/* Top Global Control Bar */}
      <div className="px-4 py-2.5 bg-[#0b1120] border-b border-slate-800/90 flex flex-wrap items-center gap-2 z-20 text-xs">
        <button
          onClick={() => setShowOutline((v) => !v)}
          className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-slate-300 cursor-pointer"
          title="显示/隐藏左侧全域大纲"
        >
          {showOutline ? <PanelLeftClose className="w-4 h-4" /> : <PanelLeftOpen className="w-4 h-4" />}
        </button>

        {/* Perspective Switcher */}
        <div className="inline-flex rounded-lg bg-slate-900 p-0.5 border border-slate-800">
          <button
            onClick={() => setPerspective('org')}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md font-medium transition cursor-pointer ${
              perspective === 'org'
                ? 'bg-cyan-500/20 text-cyan-200'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <FolderTree className="w-3.5 h-3.5" />
            组织架构视角 (OU)
          </button>
          <button
            onClick={() => setPerspective('groups')}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md font-medium transition cursor-pointer ${
              perspective === 'groups'
                ? 'bg-cyan-500/20 text-cyan-200'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Users className="w-3.5 h-3.5" />
            安全组视角 (Group)
          </button>
        </div>

        {/* Fold / Expand Controls */}
        <div className="flex items-center gap-1">
          <button
            onClick={expandSkeletonOnly}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 cursor-pointer"
            title="全部折叠为紧凑容器骨架"
          >
            <ChevronsDownUp className="w-3.5 h-3.5 text-slate-400" />
            全部折叠
          </button>
          <button
            onClick={expandRecommended}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-cyan-300 cursor-pointer"
            title="按推荐阈值智能收敛"
          >
            <Layers className="w-3.5 h-3.5" />
            智能收敛
          </button>
          <button
            onClick={expandAllContainers}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 cursor-pointer"
            title="展开所有容器分组"
          >
            <ChevronsUpDown className="w-3.5 h-3.5 text-slate-400" />
            展开全部容器
          </button>
        </div>

        {/* Per-Bucket Truncation Selector */}
        <select
          value={bucketLimit}
          onChange={(e) => {
            setBucketLimit(Number(e.target.value));
            setBucketOverrides({});
          }}
          className="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-700/80 text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
          title="每个容器下同类型实体的截断数量，超出部分自动收纳为可点击展开的 +N 气泡"
        >
          <option value={3}>单组截断：前 3 个</option>
          <option value={4}>单组截断：前 4 个 (推荐)</option>
          <option value={8}>单组截断：前 8 个</option>
          <option value={15}>单组截断：前 15 个</option>
          <option value={0}>不截断 (全部显示)</option>
        </select>

        {/* Risk Overlay & Highlight */}
        <button
          onClick={() => setOverlayRiskEdges((v) => !v)}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border transition cursor-pointer ${
            overlayRiskEdges
              ? 'bg-rose-500/20 text-rose-200 border-rose-500/40'
              : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
          }`}
        >
          <GitBranch className="w-3.5 h-3.5" />
          叠加高危红线 ({stats.overlayEdgeCount})
        </button>

        <button
          onClick={() => setRiskOnlyHighlight((v) => !v)}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border transition cursor-pointer ${
            riskOnlyHighlight
              ? 'bg-amber-500/20 text-amber-200 border-amber-500/40'
              : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
          }`}
        >
          <ShieldAlert className="w-3.5 h-3.5" />
          聚焦风险资产
        </button>

        {/* Entity Visibility Chips */}
        <div className="ml-auto hidden xl:flex items-center gap-1">
          {entityFilterOrder.map((t) => {
            const on = typeEnabled[t];
            return (
              <button
                key={t}
                onClick={() => setTypeEnabled((prev) => ({ ...prev, [t]: !prev[t] }))}
                className={`inline-flex items-center gap-1 px-2 py-1 rounded-md border text-[11px] transition cursor-pointer ${
                  on
                    ? 'bg-slate-800/90 text-slate-200 border-slate-700'
                    : 'bg-slate-950/60 text-slate-500 border-slate-800/70 line-through'
                }`}
              >
                <span
                  className="w-2 h-2 rounded-full"
                  style={{ backgroundColor: NODE_STYLE_META[t].color, opacity: on ? 1 : 0.3 }}
                />
                {NODE_STYLE_META[t].label.replace(/ \(.*\)/, '')}
              </button>
            );
          })}
        </div>
      </div>

      {/* Main 3-Pane Workspace */}
      <div className="flex-1 flex min-h-0 relative">
        {/* Left Synced Outline Tree */}
        {showOutline && (
          <aside className="w-64 xl:w-72 shrink-0 border-r border-slate-800/90 bg-[#0a101d] flex flex-col overflow-hidden">
            <div className="p-3 border-b border-slate-800/80 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-200">全域资产大纲</span>
                <span className="font-mono text-[11px] text-cyan-300 tabular-nums">
                  {stats.visibleReal}/{stats.totalReal} 展示
                </span>
              </div>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={outlineSearch}
                  onChange={(e) => setOutlineSearch(e.target.value)}
                  placeholder="快速定位用户 / 组 / 主机 / OU..."
                  className="w-full pl-8 pr-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            <div className="flex-1 overflow-y-auto p-2 space-y-0.5 text-xs">
              {/* Root Domain & Boundary Assets */}
              {model.rootId && (
                <div
                  onClick={() => focusEntityFromOutline(model.rootId)}
                  className={`flex items-center gap-2 px-2 py-1.5 rounded-lg cursor-pointer ${
                    selectedNodeId === model.rootId
                      ? 'bg-cyan-500/20 text-cyan-200'
                      : 'hover:bg-slate-800/70 text-slate-200'
                  }`}
                >
                  <span style={{ color: NODE_STYLE_META.Domain.color }}>
                    <NodeTypeIcon type="Domain" className="w-3.5 h-3.5" />
                  </span>
                  <span className="font-semibold truncate flex-1">
                    {engine.getNode(model.rootId)?.name}
                  </span>
                  <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
                </div>
              )}

              {/* Root GPOs & Trusts */}
              {[...model.rootGpos, ...model.trusts].map((id) => {
                const n = engine.getNode(id);
                if (!n) return null;
                if (outlineQuery && !n.name.toLowerCase().includes(outlineQuery)) return null;
                const risks = nodeRiskMap.get(id) || [];
                return (
                  <div
                    key={id}
                    onClick={() => focusEntityFromOutline(id)}
                    className={`flex items-center gap-2 pl-6 pr-2 py-1 rounded-lg cursor-pointer ${
                      selectedNodeId === id
                        ? 'bg-cyan-500/20 text-cyan-200'
                        : 'hover:bg-slate-800/70 text-slate-300'
                    }`}
                  >
                    <span style={{ color: NODE_STYLE_META[n.type].color }}>
                      <NodeTypeIcon type={n.type} className="w-3.5 h-3.5" />
                    </span>
                    <span className="truncate flex-1">{shortNodeName(n)}</span>
                    {risks.length > 0 && (
                      <span className="px-1 rounded bg-rose-500/20 text-rose-300 font-mono text-[10px]">
                        {risks.length}
                      </span>
                    )}
                  </div>
                );
              })}

              {/* Containers & Children */}
              {model.containers.map((c) => {
                const isExp = expandedContainers.has(c.id) || Boolean(outlineQuery);
                const matchingKids = c.children.filter((kid) => {
                  const kn = engine.getNode(kid);
                  if (!kn) return false;
                  if (!outlineQuery) return true;
                  return (
                    kn.name.toLowerCase().includes(outlineQuery) ||
                    String(kn.properties.description || '').toLowerCase().includes(outlineQuery)
                  );
                });
                const selfMatch = !outlineQuery || c.label.toLowerCase().includes(outlineQuery);
                if (outlineQuery && !selfMatch && matchingKids.length === 0) return null;

                return (
                  <div key={c.id} className="pt-0.5">
                    <div
                      onClick={() =>
                        c.isVirtual ? toggleContainer(c.id) : focusEntityFromOutline(c.id)
                      }
                      className={`flex items-center gap-1.5 pl-3 pr-2 py-1.5 rounded-lg cursor-pointer ${
                        selectedNodeId === c.id
                          ? 'bg-cyan-500/20 text-cyan-200'
                          : 'hover:bg-slate-800/70 text-slate-200'
                      }`}
                    >
                      {c.children.length > 0 ? (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleContainer(c.id);
                          }}
                          className="p-0.5 text-slate-500 hover:text-slate-200 cursor-pointer shrink-0"
                        >
                          {expandedContainers.has(c.id) ? (
                            <ChevronDown className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5" />
                          )}
                        </button>
                      ) : (
                        <span className="w-4 shrink-0" />
                      )}
                      <span style={{ color: NODE_STYLE_META[c.type].color }} className="shrink-0">
                        <NodeTypeIcon type={c.type} className="w-3.5 h-3.5" />
                      </span>
                      <span className="truncate flex-1 font-medium">{c.label}</span>
                      {c.tier0 && (
                        <span className="w-1.5 h-1.5 rounded-full bg-amber-400 shrink-0" />
                      )}
                      <span className="text-[10px] font-mono text-slate-500 shrink-0">
                        {c.children.length}
                      </span>
                    </div>

                    {isExp && matchingKids.length > 0 && (
                      <div className="space-y-0.5">
                        {matchingKids.map((kid) => {
                          const kn = engine.getNode(kid);
                          if (!kn) return null;
                          const risks = nodeRiskMap.get(kid) || [];
                          return (
                            <div
                              key={kid}
                              onClick={() => focusEntityFromOutline(kid)}
                              className={`flex items-center gap-1.5 pl-9 pr-2 py-1 rounded-lg cursor-pointer ${
                                selectedNodeId === kid
                                  ? 'bg-cyan-500/20 text-cyan-200'
                                  : 'hover:bg-slate-800/70 text-slate-300'
                              }`}
                            >
                              <span
                                style={{ color: NODE_STYLE_META[kn.type].color }}
                                className="shrink-0"
                              >
                                <NodeTypeIcon
                                  type={kn.type}
                                  isDC={Boolean(kn.properties.isDC)}
                                  className="w-3 h-3"
                                />
                              </span>
                              <span className="truncate flex-1">{shortNodeName(kn)}</span>
                              {kn.tier0 && (
                                <span className="w-1.5 h-1.5 rounded-full bg-amber-400 shrink-0" />
                              )}
                              {risks.length > 0 && (
                                <span className="px-1 rounded bg-rose-500/20 text-rose-300 font-mono text-[10px] shrink-0">
                                  {risks.length}
                                </span>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="px-3 py-2 border-t border-slate-800/80 text-[11px] text-slate-500 flex items-center justify-between">
              <span>已折叠：{stats.hiddenCount} 项</span>
              <span>双击容器可折叠</span>
            </div>
          </aside>
        )}

        {/* Center Interactive Global Canvas */}
        <div className="flex-1 relative bg-tactical-grid overflow-hidden">
          <div ref={containerRef} className="w-full h-full" />

          {/* Top-Left Compact Status Pill */}
          <div className="absolute top-3 left-3 glass-toolbar rounded-xl px-3 py-1.5 text-[11px] text-slate-300 flex items-center gap-2.5 z-10">
            <span className="font-semibold text-white">全局纵览</span>
            <span className="text-cyan-300 font-mono tabular-nums">
              已展 {stats.visibleReal} / 总计 {stats.totalReal} 实体
            </span>
            {stats.hiddenCount > 0 && (
              <span className="text-slate-400 hidden md:inline">
                · 折叠 <strong className="text-sky-300">{stats.hiddenCount}</strong> 项（点虚线{' '}
                <code className="text-sky-300">+N</code> 展开，双击分组框折叠）
              </span>
            )}
          </div>

          {/* Top-Right Contextual Actions for Selected Node / Container */}
          {selectedNodeId && (
            <div className="absolute top-3 right-3 glass-toolbar rounded-xl px-2.5 py-1.5 flex items-center gap-1.5 z-10 border-cyan-500/30">
              {selectedContainer && selectedContainer.children.length > 0 && (
                <button
                  onClick={() => toggleContainer(selectedContainer.id)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg hover:bg-slate-800 text-xs text-cyan-300 cursor-pointer"
                >
                  {selectedIsExpanded ? (
                    <>
                      <EyeOff className="w-3.5 h-3.5" />
                      收起该分组 ({selectedContainer.children.length})
                    </>
                  ) : (
                    <>
                      <Eye className="w-3.5 h-3.5" />
                      展开该分组 ({selectedContainer.children.length})
                    </>
                  )}
                </button>
              )}
              <button
                onClick={() => onFocusGraph({ mode: 'node', nodeId: selectedNodeId })}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg hover:bg-cyan-500/20 text-xs text-slate-200 hover:text-cyan-200 cursor-pointer"
              >
                <Network className="w-3.5 h-3.5 text-cyan-400" />
                在关系图谱深度分析
              </button>
            </div>
          )}

          {/* Bottom-Right Layout & Viewport Controls */}
          <div className="absolute bottom-3 right-3 glass-toolbar rounded-xl p-1.5 flex items-center gap-1 z-10">
            <select
              value={layoutMode}
              onChange={(e) => setLayoutMode(e.target.value as GlobalLayout)}
              className="px-2 py-1 rounded-lg bg-slate-900/90 border border-slate-700/80 text-xs text-slate-200 focus:outline-none cursor-pointer"
            >
              <option value="groupedMap">分区容器图谱 (推荐)</option>
              <option value="bilateral">双翼脑图 (左右展开)</option>
              <option value="radial">放射星图 (Radial)</option>
            </select>
            <button
              onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 1.2)}
              className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white cursor-pointer"
              title="放大"
            >
              <ZoomIn className="w-4 h-4" />
            </button>
            <button
              onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 0.8)}
              className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white cursor-pointer"
              title="缩小"
            >
              <ZoomOut className="w-4 h-4" />
            </button>
            <button
              onClick={() => cyRef.current?.fit(undefined, 68)}
              className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white cursor-pointer"
              title="适应画布"
            >
              <Maximize2 className="w-4 h-4" />
            </button>
            <button
              onClick={handleExportPng}
              className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-cyan-300 cursor-pointer"
              title="导出全局图谱 PNG"
            >
              <Camera className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Docked Right-Hand Inspector */}
        {(selectedNodeId || selectedEdgeId) && (
          <NodeInspector
            engine={engine}
            nodeRiskMap={nodeRiskMap}
            selectedNodeId={selectedNodeId}
            selectedEdgeId={selectedEdgeId}
            onClose={() => {
              setSelectedNodeId(null);
              setSelectedEdgeId(null);
              cyRef.current?.elements().removeClass('dimmed');
            }}
            onSelectNode={(nid) => focusEntityFromOutline(nid)}
            onFocusGraph={onFocusGraph}
            docked
          />
        )}
      </div>
    </div>
  );
}
