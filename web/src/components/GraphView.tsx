import React, { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
// @ts-ignore - cytoscape-dagre has no bundled TS types
import dagre from 'cytoscape-dagre';
import {
  ArrowDownLeft,
  ArrowUpRight,
  Camera,
  EyeOff,
  GitBranch,
  Layers,
  Maximize2,
  Route,
  Search,
  Sparkles,
  Tag,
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
import { getGraphPalette, NODE_STYLE_META, shortNodeName, type ThemeMode } from './uiTheme';
import { NodeInspector } from './NodeInspector';

// Register dagre hierarchical layout once
let dagreRegistered = false;
if (!dagreRegistered) {
  cytoscape.use(dagre);
  dagreRegistered = true;
}

// Inline crisp SVG icons encoded as data URIs for Cytoscape nodes
function svgDataUri(pathMarkup: string): string {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${pathMarkup}</svg>`;
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
}

const NODE_ICONS: Record<string, string> = {
  User: svgDataUri(
    '<circle cx="12" cy="8" r="4"/><path d="M20 21a8 8 0 0 0-16 0"/>',
  ),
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

type LayoutName = 'smartDagre' | 'cose' | 'concentric' | 'breadthfirst' | 'grid';
type PresetId = 'tier0_paths' | 'dangerous_acls' | 'delegation' | 'gpo_ou' | 'tier0_core';

interface AclViewFilterState {
  criticalOnly: boolean;
  directOnly: boolean;
  hideOwns: boolean;
  tier0TargetsOnly: boolean;
  sourceId: string;
  limit: number;
}

interface EdgeFilters {
  acl: boolean;
  delegation: boolean;
  membership: boolean;
  structure: boolean;
  trust: boolean;
}

interface GraphViewProps {
  theme: ThemeMode;
  engine: ADGraphEngine;
  nodeRiskMap: Map<string, RiskFinding[]>;
  focusRequest: GraphFocusRequest | null;
  onFocusHandled: () => void;
}

function NodePickerInput({
  engine,
  placeholder,
  valueId,
  onSelect,
}: {
  engine: ADGraphEngine;
  placeholder: string;
  valueId: string;
  onSelect: (id: string) => void;
}) {
  const [query, setQuery] = useState('');
  const [open, setOpen] = useState(false);

  const selectedNode = valueId ? engine.getNode(valueId) : undefined;
  const results = useMemo(() => engine.searchNodes(query, 10), [engine, query]);

  return (
    <div className="relative flex-1 min-w-[180px]">
      <input
        type="text"
        value={open ? query : selectedNode ? shortNodeName(selectedNode) : query}
        onFocus={() => {
          setOpen(true);
          setQuery('');
        }}
        onBlur={() => setTimeout(() => setOpen(false), 180)}
        onChange={(e) => {
          setQuery(e.target.value);
          setOpen(true);
        }}
        placeholder={placeholder}
        className="apple-input w-full px-3 py-1.5 text-xs"
      />
      {open && results.length > 0 && (
        <div className="absolute left-0 right-0 top-full mt-1 z-40 max-h-56 overflow-y-auto rounded-xl bg-[var(--bg-surface)] border border-[var(--border-strong)] shadow-xl divide-y divide-[var(--border-subtle)]">
          {results.map((n) => (
            <button
              key={n.id}
              type="button"
              onMouseDown={() => {
                onSelect(n.id);
                setQuery(shortNodeName(n));
                setOpen(false);
              }}
              className="w-full px-3 py-2 text-left hover:bg-[var(--bg-hover)] flex items-center justify-between gap-2 text-xs cursor-pointer"
            >
              <span className="text-[var(--text-primary)] truncate">{n.name}</span>
              <span
                className="text-[10px] px-1.5 py-0.5 rounded-full shrink-0 font-medium"
                style={{
                  backgroundColor: NODE_STYLE_META[n.type].softVar,
                  color: NODE_STYLE_META[n.type].textVar,
                }}
              >
                {n.type}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function GraphView({
  theme,
  engine,
  nodeRiskMap,
  focusRequest,
  onFocusHandled,
}: GraphViewProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);

  const [activePreset, setActivePreset] = useState<PresetId | null>('tier0_paths');
  const [visibleNodeIds, setVisibleNodeIds] = useState<string[]>([]);
  const [visibleEdgeIds, setVisibleEdgeIds] = useState<string[]>([]);
  const [viewTitle, setViewTitle] = useState('通往 Tier-0 的权限提升路径');
  const [viewSubtitle, setViewSubtitle] = useState('');

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  const [layoutName, setLayoutName] = useState<LayoutName>('smartDagre');
  const [aclFilter, setAclFilter] = useState<AclViewFilterState>({
    criticalOnly: false,
    directOnly: false,
    hideOwns: true,
    tier0TargetsOnly: false,
    sourceId: '',
    limit: 25,
  });
  const [totalAclMatched, setTotalAclMatched] = useState<number>(0);
  const [showEdgeLabels, setShowEdgeLabels] = useState(true);
  const [showLegend, setShowLegend] = useState(false);
  const [edgeFilters, setEdgeFilters] = useState<EdgeFilters>({
    acl: true,
    delegation: true,
    membership: true,
    structure: true,
    trust: true,
  });

  // Path Finder bar state
  const [showPathBar, setShowPathBar] = useState(false);
  const [pathSourceId, setPathSourceId] = useState('');
  const [pathTargetId, setPathTargetId] = useState('');
  const [pathControlOnly, setPathControlOnly] = useState(true);
  const [pathMessage, setPathMessage] = useState<string | null>(null);

  // Quick node locate search
  const [locateQuery, setLocateQuery] = useState('');
  const [locateOpen, setLocateOpen] = useState(false);
  const locateResults = useMemo(
    () => (locateQuery.trim() ? engine.searchNodes(locateQuery, 8) : []),
    [engine, locateQuery],
  );

  // Load initial default preset on engine change
  useEffect(() => {
    const sub = engine.getPresetSubgraph('tier0_paths');
    if (sub.nodeIds.length === 0) {
      const fallback = engine.getPresetSubgraph('tier0_core');
      setActivePreset('tier0_core');
      setVisibleNodeIds(fallback.nodeIds);
      setVisibleEdgeIds(fallback.edgeIds);
      setViewTitle(fallback.title);
      setViewSubtitle(fallback.description);
    } else {
      setActivePreset('tier0_paths');
      setVisibleNodeIds(sub.nodeIds);
      setVisibleEdgeIds(sub.edgeIds);
      setViewTitle(sub.title);
      setViewSubtitle(sub.description);
    }
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
  }, [engine]);

  // Apply incoming focus requests from Dashboard / Risks / Assets / Global Search
  useEffect(() => {
    if (!focusRequest) return;

    setPathMessage(null);
    if (focusRequest.mode === 'preset' && focusRequest.presetId) {
      const sub = engine.getPresetSubgraph(focusRequest.presetId);
      setActivePreset(focusRequest.presetId);
      setVisibleNodeIds(sub.nodeIds);
      setVisibleEdgeIds(sub.edgeIds);
      setViewTitle(sub.title);
      setViewSubtitle(sub.description);
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
    } else if (focusRequest.mode === 'node' && focusRequest.nodeId) {
      const sub = engine.getNeighborhood(focusRequest.nodeId, 'both', 1);
      setActivePreset(null);
      setVisibleNodeIds(sub.nodeIds);
      setVisibleEdgeIds(sub.edgeIds);
      setViewTitle(sub.title);
      setViewSubtitle(sub.description);
      setSelectedNodeId(focusRequest.nodeId);
      setSelectedEdgeId(null);
    } else if (
      (focusRequest.mode === 'finding' || focusRequest.mode === 'custom_subgraph') &&
      focusRequest.nodeIds
    ) {
      const nSet = new Set(focusRequest.nodeIds);
      const eSet = new Set(focusRequest.edgeIds || []);
      // Also include connecting edges between the specified nodes so the graph isn't disconnected
      for (const nid of nSet) {
        for (const e of engine.getOutEdges(nid)) {
          if (nSet.has(e.target)) {
            eSet.add(e.id);
          }
        }
      }
      // If finding has only isolated nodes (e.g., AS-REP users with no inter-edges), pull 1-hop context
      if (eSet.size === 0 && nSet.size <= 12) {
        for (const nid of Array.from(nSet)) {
          for (const e of engine.getOutEdges(nid)) {
            if (e.type === 'MemberOf' || isDangerousAclEdge(e.type) || isDelegationEdge(e.type)) {
              nSet.add(e.target);
              eSet.add(e.id);
            }
          }
        }
      }
      setActivePreset(null);
      setVisibleNodeIds(Array.from(nSet));
      setVisibleEdgeIds(Array.from(eSet));
      setViewTitle(focusRequest.label || '风险关联子图');
      setViewSubtitle(`包含 ${nSet.size} 个关联资产对象与 ${eSet.size} 条关系边`);
      setSelectedNodeId(focusRequest.nodeIds[0] || null);
      setSelectedEdgeId(null);
    }

    onFocusHandled();
  }, [focusRequest, engine, onFocusHandled]);

  const aclPrincipals = useMemo(
    () =>
      engine.getAclPrincipalSummary({
        hideOwns: aclFilter.hideOwns,
        directOnly: aclFilter.directOnly,
        criticalOnly: aclFilter.criticalOnly,
        tier0TargetsOnly: aclFilter.tier0TargetsOnly,
      }),
    [engine, aclFilter.hideOwns, aclFilter.directOnly, aclFilter.criticalOnly, aclFilter.tier0TargetsOnly],
  );

  // Recompute ACL preset view whenever ACL filter options change while in dangerous_acls mode
  useEffect(() => {
    if (activePreset !== 'dangerous_acls') return;
    const sub = engine.getDangerousAclSubgraph(aclFilter);
    setVisibleNodeIds(sub.nodeIds);
    setVisibleEdgeIds(sub.edgeIds);
    setViewTitle(sub.title);
    setViewSubtitle(sub.description);
    setTotalAclMatched(sub.totalMatchedEdges ?? sub.edgeIds.length);
  }, [engine, activePreset, aclFilter]);

  const applyPreset = (id: PresetId) => {
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setPathMessage(null);
    setActivePreset(id);
    if (id === 'dangerous_acls') {
      const sub = engine.getDangerousAclSubgraph(aclFilter);
      setVisibleNodeIds(sub.nodeIds);
      setVisibleEdgeIds(sub.edgeIds);
      setViewTitle(sub.title);
      setViewSubtitle(sub.description);
      setTotalAclMatched(sub.totalMatchedEdges ?? sub.edgeIds.length);
      return;
    }
    const sub = engine.getPresetSubgraph(id);
    setVisibleNodeIds(sub.nodeIds);
    setVisibleEdgeIds(sub.edgeIds);
    setViewTitle(sub.title);
    setViewSubtitle(sub.description);
  };

  const handleRunPathSearch = () => {
    if (!pathSourceId || !pathTargetId) {
      setPathMessage('请先选择起点和终点对象。');
      return;
    }
    const paths = engine.findShortestPaths(pathSourceId, pathTargetId, pathControlOnly, 5, 8);
    if (paths.length === 0) {
      setPathMessage('在当前筛选模式下未找到可达路径（可尝试取消“仅控制边”再试）。');
      return;
    }
    const nSet = new Set<string>();
    const eSet = new Set<string>();
    paths.forEach((p) => {
      p.nodeIds.forEach((n) => nSet.add(n));
      p.edgeIds.forEach((e) => eSet.add(e));
    });
    const src = engine.getNode(pathSourceId);
    const dst = engine.getNode(pathTargetId);
    setActivePreset(null);
    setVisibleNodeIds(Array.from(nSet));
    setVisibleEdgeIds(Array.from(eSet));
    setViewTitle(`路径追踪：${shortNodeName(src)} → ${shortNodeName(dst)}`);
    setViewSubtitle(`找到 ${paths.length} 条最短路径（最短 ${paths[0].hops} 跳）`);
    setSelectedNodeId(pathSourceId);
    setSelectedEdgeId(null);
    setPathMessage(null);
  };

  const handleExpandNode = (nodeId: string, direction: 'in' | 'out') => {
    const sub = engine.getNeighborhood(nodeId, direction, 1, 80);
    setActivePreset(null);
    setVisibleNodeIds((prev) => Array.from(new Set([...prev, ...sub.nodeIds])));
    setVisibleEdgeIds((prev) => Array.from(new Set([...prev, ...sub.edgeIds])));
  };

  const handleTraceNodeToTier0 = (nodeId: string) => {
    const tier0Targets = engine.snapshot.nodes
      .filter((n) => n.tier0 && n.id !== nodeId)
      .map((n) => n.id);
    let bestPath: { nodeIds: string[]; edgeIds: string[]; targetId: string; hops: number } | null = null;
    for (const t0 of tier0Targets) {
      const found = engine.findShortestPaths(nodeId, t0, true, 1, 7);
      if (found.length > 0 && (!bestPath || found[0].hops < bestPath.hops)) {
        bestPath = found[0];
      }
    }
    const src = engine.getNode(nodeId);
    if (!bestPath) {
      setPathMessage(`未发现从 ${shortNodeName(src)} 指向 Tier-0 资产的可达提权路径。`);
      return;
    }
    const dst = engine.getNode(bestPath.targetId);
    setActivePreset(null);
    setVisibleNodeIds(bestPath.nodeIds);
    setVisibleEdgeIds(bestPath.edgeIds);
    setViewTitle(`Tier-0 提权路径：${shortNodeName(src)} → ${shortNodeName(dst)}`);
    setViewSubtitle(`共 ${bestPath.hops} 跳`);
    setSelectedNodeId(nodeId);
    setSelectedEdgeId(null);
    setPathMessage(null);
  };

  const handleHideSelectedNode = () => {
    if (!selectedNodeId) return;
    setVisibleNodeIds((prev) => prev.filter((id) => id !== selectedNodeId));
    setVisibleEdgeIds((prev) =>
      prev.filter((eid) => {
        const e = engine.getEdge(eid);
        return e && e.source !== selectedNodeId && e.target !== selectedNodeId;
      }),
    );
    setSelectedNodeId(null);
  };

  // Build Cytoscape elements filtered by active edge filters
  const cyElements = useMemo<ElementDefinition[]>(() => {
    const nodeSet = new Set(visibleNodeIds);
    const elements: ElementDefinition[] = [];

    for (const nid of nodeSet) {
      const n = engine.getNode(nid);
      if (!n) continue;
      const risks = nodeRiskMap.get(nid) || [];
      const hasCritical = risks.some((r) => r.severity === 'critical');
      const hasRisk = risks.length > 0;
      const iconKey = n.type === 'Computer' && n.properties.isDC ? 'DC' : n.type;

      elements.push({
        group: 'nodes',
        data: {
          id: n.id,
          label: shortNodeName(n),
          fullName: n.name,
          nodeType: n.type,
          color: NODE_STYLE_META[n.type].color,
          shape: NODE_SHAPES[n.type] || 'ellipse',
          icon: NODE_ICONS[iconKey] || NODE_ICONS.User,
          tier0: n.tier0 ? 'yes' : 'no',
          enabled: n.enabled ? 'yes' : 'no',
          riskLevel: hasCritical ? 'critical' : hasRisk ? 'high' : 'none',
        },
      });
    }

    for (const eid of visibleEdgeIds) {
      const e = engine.getEdge(eid);
      if (!e) continue;
      if (!nodeSet.has(e.source) || !nodeSet.has(e.target)) continue;
      const meta = getEdgeMeta(e.type);
      if (!edgeFilters[meta.category]) continue;

      elements.push({
        group: 'edges',
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          label: e.type,
          category: meta.category,
          color: meta.color,
          isDanger: isDangerousAclEdge(e.type) ? 'yes' : 'no',
        },
      });
    }

    return elements;
  }, [engine, visibleNodeIds, visibleEdgeIds, edgeFilters, nodeRiskMap]);

  // Build theme-aware Apple Freeform / macOS Graphite Cytoscape stylesheet
  const getStylesheet = (edgeLabelsVisible: boolean, currentTheme: ThemeMode): any[] => {
    const p = getGraphPalette(currentTheme);
    return [
      {
        selector: 'node',
        style: {
          shape: 'data(shape)',
          width: 44,
          height: 44,
          'background-color': 'data(color)',
          'background-image': 'data(icon)',
          'background-fit': 'none',
          'background-width': '52%',
          'background-height': '52%',
          'border-width': 2.5,
          'border-color': p.nodeBorder,
          label: 'data(label)',
          color: p.labelColor,
          'font-size': 11,
          'font-weight': 600,
          'font-family': '-apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif',
          'text-valign': 'bottom',
          'text-halign': 'center',
          'text-margin-y': 7,
          'text-background-color': p.labelBg,
          'text-background-opacity': 0.94,
          'text-background-padding': '3px',
          'text-background-shape': 'roundrectangle',
          'text-max-width': '130px',
          'text-wrap': 'ellipsis',
          'transition-property': 'opacity, border-width, border-color',
          'transition-duration': 150,
        },
      },
      {
        selector: 'node[tier0 = "yes"]',
        style: {
          width: 52,
          height: 52,
          'border-width': 3.5,
          'border-color': '#ff9500',
          'outline-width': 4,
          'outline-color': '#ff9500',
          'outline-opacity': 0.24,
          'outline-offset': 2,
        },
      },
      {
        selector: 'node[riskLevel = "critical"][tier0 = "no"]',
        style: {
          'border-width': 3,
          'border-color': '#ff3b30',
          'outline-width': 3.5,
          'outline-color': '#ff3b30',
          'outline-opacity': 0.22,
          'outline-offset': 2,
        },
      },
      {
        selector: 'node[enabled = "no"]',
        style: {
          'background-opacity': 0.52,
          'border-style': 'dashed',
          'border-color': '#8e8e93',
        },
      },
      {
        selector: 'edge',
        style: {
          width: 2,
          'line-color': 'data(color)',
          'target-arrow-color': 'data(color)',
          'target-arrow-shape': 'triangle',
          'arrow-scale': 1.0,
          'curve-style': 'bezier',
          opacity: 0.88,
          label: edgeLabelsVisible ? 'data(label)' : '',
          color: p.edgeLabelColor,
          'font-size': 9.5,
          'font-family': '"SF Mono", ui-monospace, Menlo, monospace',
          'text-rotation': 'autorotate',
          'text-background-color': p.labelBg,
          'text-background-opacity': 0.94,
          'text-background-padding': '2.5px',
          'text-background-shape': 'roundrectangle',
          'text-border-width': 0.8,
          'text-border-color': 'data(color)',
          'text-border-opacity': 0.4,
        },
      },
      {
        selector: 'edge[isDanger = "yes"]',
        style: {
          width: 2.6,
          color: p.dangerLabelColor,
          'font-weight': 700,
          opacity: 0.96,
        },
      },
      {
        selector: 'edge[category = "delegation"]',
        style: {
          width: 2.4,
          'line-style': 'dashed',
          'line-dash-pattern': [7, 4],
          color: '#c93400',
        },
      },
      {
        selector: 'edge[category = "structure"]',
        style: {
          width: 1.6,
          'line-style': 'dotted',
          opacity: 0.72,
        },
      },
      {
        selector: 'node:selected',
        style: {
          'border-width': 4,
          'border-color': '#007aff',
          'outline-width': 5,
          'outline-color': '#007aff',
          'outline-opacity': 0.32,
          'outline-offset': 3,
        },
      },
      {
        selector: 'edge:selected',
        style: {
          width: 3.6,
          opacity: 1,
        },
      },
      {
        selector: '.dimmed',
        style: {
          opacity: 0.16,
        },
      },
    ];
  };

  const fitGraphCleanly = (cy: Core) => {
    if (cy.nodes().length === 0) return;
    // Fit with generous breathing room so floating top-left status card never covers nodes
    cy.fit(undefined, 110);
    if (cy.zoom() > 1.05) {
      cy.zoom({
        level: 1.05,
        renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
      });
    }
    cy.panBy({ x: 0, y: 20 });
  };

  const runSmartPackedDagre = (cy: Core) => {
    const components = cy.elements().components();
    if (components.length === 0) return;

    interface PackedComp {
      comp: cytoscape.CollectionReturnValue;
      w: number;
      h: number;
      x1: number;
      y1: number;
      nodeCount: number;
      hasTier0: boolean;
    }

    const laidOut: PackedComp[] = [];
    for (const comp of components) {
      if (comp.nodes().length === 1) {
        comp.nodes().first().position({ x: 0, y: 0 });
      } else {
        comp
          .layout({
            name: 'dagre',
            rankDir: 'LR',
            rankSep: 185,
            nodeSep: 76,
            edgeSep: 28,
            fit: false,
            animate: false,
          } as any)
          .run();
      }
      let bb = comp.boundingBox({ includeLabels: true });
      // If a single component is an extreme vertical star (e.g. 1 group -> 20 targets in real AD),
      // arrange it radially with the hub in the center so it never forms a skinny unreadable vertical column.
      if (comp.nodes().length >= 10 && bb.h > bb.w * 1.65) {
        comp
          .layout({
            name: 'concentric',
            fit: false,
            animate: false,
            minNodeSpacing: 64,
            concentric: (n: any) => n.degree(),
            levelWidth: () => 2,
          } as any)
          .run();
        bb = comp.boundingBox({ includeLabels: true });
      }
      laidOut.push({
        comp,
        w: Math.max(bb.w, 140),
        h: Math.max(bb.h, 96),
        x1: bb.x1,
        y1: bb.y1,
        nodeCount: comp.nodes().length,
        hasTier0: comp.nodes('[tier0 = "yes"]').length > 0,
      });
    }

    // Put Tier-0 and richer chains first so the eye lands on high-value structures first
    laidOut.sort(
      (a, b) =>
        Number(b.hasTier0) - Number(a.hasTier0) ||
        b.nodeCount - a.nodeCount ||
        b.w - a.w,
    );

    const colGap = 150;
    const rowGap = 96;
    const viewportW = cy.width() || 1200;
    const viewportH = cy.height() || 720;
    const aspect = Math.max(1.3, Math.min(2.2, viewportW / Math.max(360, viewportH)));

    const totalArea = laidOut.reduce(
      (acc, item) => acc + (item.w + colGap) * (item.h + rowGap),
      0,
    );
    const maxSingleW = Math.max(...laidOut.map((i) => i.w));
    const targetRowWidth = Math.max(maxSingleW, Math.sqrt(totalArea * aspect));

    let cursorX = 0;
    let cursorY = 0;
    let rowMaxH = 0;

    cy.batch(() => {
      for (const item of laidOut) {
        if (cursorX > 0 && cursorX + item.w > targetRowWidth) {
          cursorX = 0;
          cursorY += rowMaxH + rowGap;
          rowMaxH = 0;
        }
        const dx = cursorX - item.x1;
        const dy = cursorY - item.y1;
        item.comp.nodes().forEach((n) => {
          const pos = n.position();
          n.position({ x: pos.x + dx, y: pos.y + dy });
        });
        cursorX += item.w + colGap;
        rowMaxH = Math.max(rowMaxH, item.h);
      }
    });

    fitGraphCleanly(cy);
  };

  const runLayout = (cy: Core, name: LayoutName) => {
    const nodeCount = cy.nodes().length;
    if (nodeCount === 0) return;

    if (name === 'smartDagre') {
      runSmartPackedDagre(cy);
      return;
    }

    let opts: any;
    if (name === 'cose') {
      opts = {
        name: 'cose',
        idealEdgeLength: 165,
        nodeOverlap: 36,
        nodeRepulsion: () => 12000,
        padding: 96,
        animate: true,
        animationDuration: 420,
        randomize: false,
      };
    } else if (name === 'concentric') {
      opts = {
        name: 'concentric',
        padding: 96,
        minNodeSpacing: 68,
        animate: true,
        animationDuration: 360,
        concentric: (n: any) => (n.data('tier0') === 'yes' ? 10 : n.degree()),
      };
    } else if (name === 'grid') {
      opts = {
        name: 'grid',
        padding: 96,
        avoidOverlap: true,
        avoidOverlapPadding: 44,
        condense: false,
        animate: true,
        animationDuration: 320,
      };
    } else {
      opts = {
        name: 'breadthfirst',
        directed: true,
        spacingFactor: 1.5,
        padding: 96,
        animate: true,
        animationDuration: 360,
      };
    }
    cy.layout(opts).run();
  };

  // Mount & update Cytoscape instance
  useEffect(() => {
    if (!containerRef.current) return;

    if (!cyRef.current) {
      const cy = cytoscape({
        container: containerRef.current,
        elements: cyElements,
        style: getStylesheet(showEdgeLabels, theme),
        minZoom: 0.2,
        maxZoom: 3,
        wheelSensitivity: 0.25,
      });

      cy.on('tap', 'node', (evt) => {
        const nid = evt.target.id();
        setSelectedNodeId(nid);
        setSelectedEdgeId(null);
        // Highlight connected neighborhood, dim unrelated elements
        cy.elements().addClass('dimmed');
        const hood = evt.target.closedNeighborhood();
        hood.removeClass('dimmed');
      });

      cy.on('tap', 'edge', (evt) => {
        const eid = evt.target.id();
        setSelectedEdgeId(eid);
        setSelectedNodeId(null);
        cy.elements().addClass('dimmed');
        evt.target.removeClass('dimmed');
        evt.target.connectedNodes().removeClass('dimmed');
      });

      cy.on('tap', (evt) => {
        if (evt.target === cy) {
          cy.elements().removeClass('dimmed');
          setSelectedNodeId(null);
          setSelectedEdgeId(null);
        }
      });

      cyRef.current = cy;
      runLayout(cy, layoutName);
    } else {
      const cy = cyRef.current;
      cy.batch(() => {
        cy.elements().remove();
        cy.add(cyElements);
      });
      cy.elements().removeClass('dimmed');
      runLayout(cy, layoutName);
    }
  }, [cyElements]);

  // Update layout when layout selector changes
  useEffect(() => {
    if (cyRef.current) {
      runLayout(cyRef.current, layoutName);
    }
  }, [layoutName]);

  // Update edge labels or theme dynamically without relayout
  useEffect(() => {
    if (cyRef.current) {
      cyRef.current.style(getStylesheet(showEdgeLabels, theme));
    }
  }, [showEdgeLabels, theme]);

  // Cleanup on unmount
  useEffect(() => {
    return () => {
      cyRef.current?.destroy();
      cyRef.current = null;
    };
  }, []);

  const handleExportPng = () => {
    const cy = cyRef.current;
    if (!cy) return;
    const png64 = cy.png({
      bg: getGraphPalette(theme).exportBg,
      full: true,
      scale: 2,
    });
    const a = document.createElement('a');
    a.href = png64;
    a.download = `bloodog_graph_${new Date().toISOString().slice(0, 10)}.png`;
    a.click();
  };

  const handleLocateNode = (node: ADNode) => {
    setLocateQuery('');
    setLocateOpen(false);
    const cy = cyRef.current;
    if (cy && cy.getElementById(node.id).length > 0) {
      const el = cy.getElementById(node.id);
      cy.elements().addClass('dimmed');
      el.closedNeighborhood().removeClass('dimmed');
      cy.animate({ center: { eles: el }, zoom: 1.25 }, { duration: 300 });
      setSelectedNodeId(node.id);
      setSelectedEdgeId(null);
    } else {
      const sub = engine.getNeighborhood(node.id, 'both', 1);
      setActivePreset(null);
      setVisibleNodeIds(sub.nodeIds);
      setVisibleEdgeIds(sub.edgeIds);
      setViewTitle(sub.title);
      setViewSubtitle(sub.description);
      setSelectedNodeId(node.id);
      setSelectedEdgeId(null);
    }
  };

  const presets: Array<{ id: PresetId; label: string }> = [
    { id: 'tier0_paths', label: 'Tier-0 提权路径' },
    { id: 'dangerous_acls', label: '高危 ACL 拓扑' },
    { id: 'delegation', label: 'Kerberos 委派' },
    { id: 'gpo_ou', label: 'GPO 与 OU 链' },
    { id: 'tier0_core', label: 'Tier-0 核心与信任' },
  ];

  const renderedNodeCount = cyElements.filter((e) => e.group === 'nodes').length;
  const renderedEdgeCount = cyElements.filter((e) => e.group === 'edges').length;

  return (
    <div className="h-[calc(100vh-100px)] flex flex-col overflow-hidden">
      {/* Top Query & Preset Ribbon */}
      <div
        className="px-4 py-2.5 flex flex-wrap items-center gap-2.5 z-20"
        style={{
          backgroundColor: 'var(--bg-surface)',
          borderBottom: '1px solid var(--border)',
        }}
      >
        <div className="apple-segmented flex-wrap">
          {presets.map((p) => {
            const active = activePreset === p.id;
            return (
              <button
                key={p.id}
                onClick={() => applyPreset(p.id)}
                data-active={active}
                className="apple-segmented-item px-3 py-1.5 text-[12px]"
              >
                {p.label}
              </button>
            );
          })}
        </div>

        <button
          onClick={() => setShowPathBar((v) => !v)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[9px] text-[12px] font-medium transition cursor-pointer"
          style={
            showPathBar
              ? {
                  backgroundColor: 'var(--indigo-soft)',
                  color: 'var(--indigo)',
                  border: '1px solid var(--indigo-border)',
                }
              : {
                  backgroundColor: 'var(--bg-subtle)',
                  color: 'var(--text-primary)',
                  border: '1px solid var(--border)',
                }
          }
        >
          <Route className="w-3.5 h-3.5" />
          A → B 路径追踪
        </button>

        {/* Quick Node Search in Graph */}
        <div className="relative ml-auto min-w-[210px] max-w-xs flex-1">
          <Search
            className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2"
            style={{ color: 'var(--text-tertiary)' }}
          />
          <input
            type="text"
            value={locateQuery}
            onFocus={() => setLocateOpen(true)}
            onBlur={() => setTimeout(() => setLocateOpen(false), 180)}
            onChange={(e) => {
              setLocateQuery(e.target.value);
              setLocateOpen(true);
            }}
            placeholder="在图谱中定位任意账号/组/主机..."
            className="apple-input w-full pl-8 pr-3 py-1.5 text-[12px]"
          />
          {locateOpen && locateResults.length > 0 && (
            <div
              className="absolute right-0 left-0 top-full mt-1.5 z-50 rounded-xl max-h-64 overflow-y-auto py-1"
              style={{
                backgroundColor: 'var(--bg-surface)',
                border: '1px solid var(--border-strong)',
                boxShadow: 'var(--shadow-elevated)',
              }}
            >
              {locateResults.map((n) => (
                <button
                  key={n.id}
                  onMouseDown={() => handleLocateNode(n)}
                  className="w-full px-3 py-2 text-left flex items-center justify-between gap-2 text-[12px] cursor-pointer transition hover:bg-[var(--bg-hover)]"
                >
                  <span className="truncate font-medium" style={{ color: 'var(--text-primary)' }}>
                    {n.name}
                  </span>
                  <span
                    className="text-[10px] px-2 py-0.5 rounded-full font-medium shrink-0"
                    style={{
                      backgroundColor: NODE_STYLE_META[n.type].softVar,
                      color: NODE_STYLE_META[n.type].textVar,
                    }}
                  >
                    {n.type}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* ACL Focus & Noise-Reduction Ribbon when in dangerous_acls preset */}
      {activePreset === 'dangerous_acls' && (
        <div
          className="px-4 py-2 flex flex-wrap items-center gap-2 text-[12px] z-20"
          style={{
            backgroundColor: 'var(--bg-surface-alt)',
            borderBottom: '1px solid var(--border)',
          }}
        >
          <span className="font-medium shrink-0" style={{ color: 'var(--text-secondary)' }}>
            ACL 降噪筛选：
          </span>
          {[
            { key: 'criticalOnly', label: '仅核心提权 (DCSync/GenericAll/WriteDacl)' },
            { key: 'tier0TargetsOnly', label: '仅指向 Tier-0' },
            { key: 'directOnly', label: '仅显式授权 (去继承)' },
            { key: 'hideOwns', label: '隐藏 Owns 噪音' },
          ].map((item) => {
            const k = item.key as 'criticalOnly' | 'tier0TargetsOnly' | 'directOnly' | 'hideOwns';
            const on = aclFilter[k];
            return (
              <button
                key={item.key}
                onClick={() => setAclFilter((prev) => ({ ...prev, [k]: !prev[k] }))}
                className="px-2.5 py-1 rounded-full font-medium transition cursor-pointer"
                style={
                  on
                    ? {
                        backgroundColor: 'var(--red-soft)',
                        color: 'var(--red)',
                        border: '1px solid var(--red-border)',
                      }
                    : {
                        backgroundColor: 'var(--bg-surface)',
                        color: 'var(--text-secondary)',
                        border: '1px solid var(--border-strong)',
                      }
                }
              >
                {item.label}
              </button>
            );
          })}

          <select
            value={aclFilter.sourceId}
            onChange={(e) => setAclFilter((prev) => ({ ...prev, sourceId: e.target.value }))}
            className="apple-input px-2.5 py-1 text-[12px] max-w-[220px] cursor-pointer"
            title="按授权主体聚焦查看，避免大规模域下节点过多"
          >
            <option value="">全部授权主体 ({aclPrincipals.length})</option>
            {aclPrincipals.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name.split('@')[0]} ({p.edgeCount} 条)
              </option>
            ))}
          </select>

          <select
            value={aclFilter.limit}
            onChange={(e) => setAclFilter((prev) => ({ ...prev, limit: Number(e.target.value) }))}
            className="apple-input ml-auto px-2.5 py-1 text-[12px] cursor-pointer"
            title="限制同屏渲染边数以保证清晰可读"
          >
            <option value={25}>展示 Top 25 条 (推荐)</option>
            <option value={50}>展示 Top 50 条</option>
            <option value={100}>展示 Top 100 条</option>
            <option value={0}>全部展示 ({totalAclMatched} 条)</option>
          </select>
        </div>
      )}

      {/* Collapsible A -> B Path Finder Bar */}
      {showPathBar && (
        <div
          className="px-4 py-2.5 flex flex-wrap items-center gap-2.5 z-20"
          style={{
            backgroundColor: 'var(--bg-surface-alt)',
            borderBottom: '1px solid var(--border)',
          }}
        >
          <span className="text-[12px] font-semibold shrink-0" style={{ color: 'var(--indigo)' }}>
            最短路径查询：
          </span>
          <NodePickerInput
            engine={engine}
            placeholder="选择起点主体 (如 chenhao / DevOps)"
            valueId={pathSourceId}
            onSelect={setPathSourceId}
          />
          <span className="text-[12px]" style={{ color: 'var(--text-tertiary)' }}>
            →
          </span>
          <NodePickerInput
            engine={engine}
            placeholder="选择目标资产 (如 Domain Admins / DC01)"
            valueId={pathTargetId}
            onSelect={setPathTargetId}
          />
          <label
            className="inline-flex items-center gap-1.5 text-[12px] cursor-pointer select-none"
            style={{ color: 'var(--text-secondary)' }}
          >
            <input
              type="checkbox"
              checked={pathControlOnly}
              onChange={(e) => setPathControlOnly(e.target.checked)}
              style={{ accentColor: 'var(--accent)' }}
            />
            仅沿权限/提权边
          </label>
          <button
            onClick={handleRunPathSearch}
            className="apple-btn-primary px-3.5 py-1.5 text-[12px]"
          >
            追踪路径
          </button>
          {pathMessage && (
            <span className="text-[12px] font-medium" style={{ color: 'var(--orange)' }}>
              {pathMessage}
            </span>
          )}
        </div>
      )}

      {/* Main Split: Interactive Canvas + Docked Inspector */}
      <div className="flex-1 flex min-h-0 relative">
        <div className="flex-1 relative apple-freeform-grid overflow-hidden">
          {/* Cytoscape Canvas Mount */}
          <div ref={containerRef} className="w-full h-full" />

          {/* Empty state overlay */}
          {renderedNodeCount === 0 && (
            <div
              className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none gap-2"
              style={{ color: 'var(--text-secondary)' }}
            >
              <Sparkles className="w-8 h-8 opacity-40" style={{ color: 'var(--accent)' }} />
              <div className="text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                当前筛选视图下无节点
              </div>
              <div className="text-[12px]" style={{ color: 'var(--text-tertiary)' }}>
                可切换上方预设视角，或使用搜索框定位单个 AD 对象展开分析
              </div>
            </div>
          )}

          {/* Top-Left Floating Status & Edge Filter Chips */}
          <div
            className="absolute top-3.5 left-3.5 max-w-[calc(100%-28px)] apple-glass rounded-2xl px-4 py-3 space-y-2 z-10"
            style={{ boxShadow: 'var(--shadow-elevated)' }}
          >
            <div className="flex items-center gap-2.5 flex-wrap">
              <div className="text-[13px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                {viewTitle}
              </div>
              <span
                className="text-[11px] font-mono font-semibold px-2 py-0.5 rounded-full tabular-nums"
                style={{
                  backgroundColor: 'var(--accent-soft)',
                  color: 'var(--accent)',
                }}
              >
                {renderedNodeCount} 节点 · {renderedEdgeCount} 边
              </span>
            </div>
            {viewSubtitle && (
              <div className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                {viewSubtitle}
              </div>
            )}
            <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
              {(
                [
                  { key: 'acl', label: '高危 ACL', color: '#ff3b30' },
                  { key: 'delegation', label: '委派', color: '#ff9500' },
                  { key: 'membership', label: '组成员', color: '#007aff' },
                  { key: 'structure', label: 'OU/GPO', color: '#34c759' },
                  { key: 'trust', label: '域信任', color: '#30b0c7' },
                ] as const
              ).map((item) => {
                const enabled = edgeFilters[item.key];
                return (
                  <button
                    key={item.key}
                    onClick={() =>
                      setEdgeFilters((prev) => ({
                        ...prev,
                        [item.key]: !prev[item.key],
                      }))
                    }
                    className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium transition cursor-pointer ${
                      enabled ? '' : 'line-through opacity-55'
                    }`}
                    style={{
                      backgroundColor: enabled ? 'var(--bg-surface)' : 'var(--bg-subtle)',
                      color: enabled ? 'var(--text-primary)' : 'var(--text-tertiary)',
                      border: '1px solid var(--border-strong)',
                    }}
                  >
                    <span
                      className="w-2 h-2 rounded-full"
                      style={{
                        backgroundColor: item.color,
                        opacity: enabled ? 1 : 0.35,
                      }}
                    />
                    {item.label}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Floating Notification Toast if path trace fails */}
          {pathMessage && !showPathBar && (
            <div
              className="absolute top-3.5 right-3.5 apple-glass rounded-xl px-3.5 py-2 text-[12px] font-medium z-20"
              style={{
                color: 'var(--orange)',
                borderColor: 'var(--orange-border)',
                boxShadow: 'var(--shadow-elevated)',
              }}
            >
              {pathMessage}
            </div>
          )}

          {/* Bottom-Left Collapsible Legend */}
          <div
            className="absolute bottom-3.5 left-3.5 apple-glass rounded-2xl px-3.5 py-2.5 text-[11px] z-10"
            style={{ boxShadow: 'var(--shadow-elevated)' }}
          >
            <button
              onClick={() => setShowLegend((v) => !v)}
              className="flex items-center gap-1.5 font-semibold cursor-pointer"
              style={{ color: 'var(--text-primary)' }}
            >
              <Layers className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
              图例说明
            </button>
            {showLegend && (
              <div
                className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1.5 pt-2"
                style={{ borderTop: '1px solid var(--border)' }}
              >
                {(Object.keys(NODE_STYLE_META) as NodeType[]).map((t) => (
                  <div
                    key={t}
                    className="flex items-center gap-1.5"
                    style={{ color: 'var(--text-secondary)' }}
                  >
                    <span
                      className="w-2.5 h-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: NODE_STYLE_META[t].color }}
                    />
                    <span>{NODE_STYLE_META[t].label}</span>
                  </div>
                ))}
                <div
                  className="col-span-2 flex items-center gap-3 pt-1.5 text-[10px]"
                  style={{
                    borderTop: '1px solid var(--border-subtle)',
                    color: 'var(--text-tertiary)',
                  }}
                >
                  <span className="inline-flex items-center gap-1">
                    <span
                      className="w-2.5 h-2.5 rounded-full border-2"
                      style={{ borderColor: '#ff9500' }}
                    />
                    琥珀光圈 = Tier-0
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span
                      className="w-2.5 h-2.5 rounded-full border-2"
                      style={{ borderColor: '#ff3b30' }}
                    />
                    红色光圈 = 严重风险
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* Top-Right Context Actions when a Node is Selected */}
          {selectedNodeId && (
            <div
              className="absolute top-3.5 right-3.5 apple-glass rounded-xl px-2 py-1.5 flex items-center gap-1 z-10"
              style={{ boxShadow: 'var(--shadow-elevated)' }}
            >
              <button
                onClick={() => handleExpandNode(selectedNodeId, 'in')}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg hover:bg-[var(--bg-hover)] text-[12px] font-medium cursor-pointer transition"
                style={{ color: 'var(--text-primary)' }}
                title="将控制该节点的上游对象加入当前图谱"
              >
                <ArrowDownLeft className="w-3.5 h-3.5" style={{ color: 'var(--red)' }} />
                展开入向
              </button>
              <button
                onClick={() => handleExpandNode(selectedNodeId, 'out')}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg hover:bg-[var(--bg-hover)] text-[12px] font-medium cursor-pointer transition"
                style={{ color: 'var(--text-primary)' }}
                title="将该节点能控制的下游对象加入当前图谱"
              >
                <ArrowUpRight className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
                展开出向
              </button>
              <button
                onClick={() => handleTraceNodeToTier0(selectedNodeId)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[12px] font-semibold cursor-pointer transition"
                style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
              >
                <GitBranch className="w-3.5 h-3.5" />
                追踪 Tier-0
              </button>
              <button
                onClick={handleHideSelectedNode}
                className="inline-flex items-center gap-1 p-1.5 rounded-lg hover:bg-[var(--red-soft)] text-[12px] cursor-pointer transition"
                style={{ color: 'var(--text-secondary)' }}
                title="从当前画布隐藏此节点"
              >
                <EyeOff className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          {/* Bottom-Right Viewport & Layout Toolbar */}
          <div
            className="absolute bottom-3.5 right-3.5 apple-glass rounded-xl p-1.5 flex items-center gap-1 z-10"
            style={{ boxShadow: 'var(--shadow-elevated)' }}
          >
            <select
              value={layoutName}
              onChange={(e) => setLayoutName(e.target.value as LayoutName)}
              className="apple-input px-2.5 py-1 text-[12px] cursor-pointer"
              title="切换图谱布局算法"
            >
              <option value="smartDagre">智能分块拓扑 (推荐)</option>
              <option value="cose">力导向散开 (COSE)</option>
              <option value="concentric">同心圆聚合</option>
              <option value="breadthfirst">树状分层</option>
              <option value="grid">网格平铺</option>
            </select>

            <button
              onClick={() => setShowEdgeLabels((v) => !v)}
              className="p-1.5 rounded-lg transition cursor-pointer"
              style={
                showEdgeLabels
                  ? { backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }
                  : { color: 'var(--text-secondary)' }
              }
              title="显示/隐藏关系边标签"
            >
              <Tag className="w-4 h-4" />
            </button>
            <button
              onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 1.2)}
              className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer transition"
              style={{ color: 'var(--text-secondary)' }}
              title="放大"
            >
              <ZoomIn className="w-4 h-4" />
            </button>
            <button
              onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 0.8)}
              className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer transition"
              style={{ color: 'var(--text-secondary)' }}
              title="缩小"
            >
              <ZoomOut className="w-4 h-4" />
            </button>
            <button
              onClick={() => cyRef.current && fitGraphCleanly(cyRef.current)}
              className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer transition"
              style={{ color: 'var(--text-secondary)' }}
              title="适应画布"
            >
              <Maximize2 className="w-4 h-4" />
            </button>
            <button
              onClick={handleExportPng}
              className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer transition"
              style={{ color: 'var(--accent)' }}
              title="导出高清 PNG 图片"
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
            onSelectNode={(nid) => {
              const target = engine.getNode(nid);
              if (target) handleLocateNode(target);
            }}
            onFocusGraph={(req) => {
              if (req.mode === 'node' && req.nodeId) {
                const target = engine.getNode(req.nodeId);
                if (target) handleLocateNode(target);
              }
            }}
            onExpandNode={handleExpandNode}
            onTraceToTier0={handleTraceNodeToTier0}
            docked
          />
        )}
      </div>
    </div>
  );
}
