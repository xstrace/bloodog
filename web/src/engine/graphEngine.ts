import DirectedGraph from 'graphology';
import type { ADEdge, ADNode, ADSnapshot, EscalationPath } from '../types/snapshot';
import { getEdgeMeta, isDangerousAclEdge, isDelegationEdge } from './edgeMeta';

export interface SubgraphResult {
  nodeIds: string[];
  edgeIds: string[];
  title: string;
  description: string;
  totalMatchedEdges?: number;
}

export interface AclSubgraphOptions {
  /** Only show highest-severity rights (DCSync, GenericAll, WriteDacl, WriteOwner, AllExtendedRights, WriteKeyCredentialLink) */
  criticalOnly?: boolean;
  /** Exclude inherited ACEs to focus on explicit direct delegations */
  directOnly?: boolean;
  /** Exclude noisy Owns edges */
  hideOwns?: boolean;
  /** Only show ACLs pointing to Tier-0 targets */
  tier0TargetsOnly?: boolean;
  /** Focus on a single ACL source principal ID */
  sourceId?: string;
  /** Max edges to display on canvas at once (0 = unlimited) */
  limit?: number;
}

export interface AclPrincipalStat {
  id: string;
  name: string;
  type: ADNode['type'];
  edgeCount: number;
  criticalCount: number;
}

const CRITICAL_ACL_TYPES = new Set([
  'DCSync',
  'GenericAll',
  'WriteDacl',
  'WriteOwner',
  'AllExtendedRights',
  'WriteKeyCredentialLink',
]);

function aclPriorityScore(edge: ADEdge, target?: ADNode): number {
  let score = 40;
  if (edge.type === 'DCSync') score = 100;
  else if (CRITICAL_ACL_TYPES.has(edge.type)) score = 85;
  else if (
    edge.type === 'ForceChangePassword' ||
    edge.type === 'WriteMembers' ||
    edge.type === 'WriteAllowedToAct' ||
    edge.type === 'WriteGPLink' ||
    edge.type === 'AddSelf'
  ) {
    score = 70;
  } else if (edge.type === 'GenericWrite' || edge.type === 'WriteSPN') {
    score = 55;
  } else if (edge.type === 'ReadLAPSPassword') {
    score = 45;
  } else if (edge.type === 'Owns') {
    score = 25;
  }

  if (target?.tier0) score += 30;
  if (target?.type === 'Domain' || target?.type === 'GPO') score += 15;
  if (!edge.properties.inherited) score += 10;
  return score;
}

export class ADGraphEngine {
  readonly snapshot: ADSnapshot;
  readonly nodeMap: Map<string, ADNode>;
  readonly edgeMap: Map<string, ADEdge>;
  readonly graph: DirectedGraph;
  readonly outEdgesByNode: Map<string, ADEdge[]>;
  readonly inEdgesByNode: Map<string, ADEdge[]>;

  constructor(snapshot: ADSnapshot) {
    this.snapshot = snapshot;
    this.nodeMap = new Map();
    this.edgeMap = new Map();
    this.outEdgesByNode = new Map();
    this.inEdgesByNode = new Map();
    this.graph = new DirectedGraph({ multi: true, allowSelfLoops: false });

    for (const node of snapshot.nodes) {
      this.nodeMap.set(node.id, node);
      this.outEdgesByNode.set(node.id, []);
      this.inEdgesByNode.set(node.id, []);
      if (!this.graph.hasNode(node.id)) {
        this.graph.addNode(node.id, node);
      }
    }

    for (const edge of snapshot.edges) {
      if (!this.nodeMap.has(edge.source) || !this.nodeMap.has(edge.target)) continue;
      if (edge.source === edge.target) continue;
      this.edgeMap.set(edge.id, edge);
      this.outEdgesByNode.get(edge.source)!.push(edge);
      this.inEdgesByNode.get(edge.target)!.push(edge);
      if (!this.graph.hasEdge(edge.id)) {
        this.graph.addDirectedEdgeWithKey(edge.id, edge.source, edge.target, edge);
      }
    }
  }

  getNode(id: string): ADNode | undefined {
    return this.nodeMap.get(id);
  }

  getEdge(id: string): ADEdge | undefined {
    return this.edgeMap.get(id);
  }

  getOutEdges(nodeId: string): ADEdge[] {
    return this.outEdgesByNode.get(nodeId) || [];
  }

  getInEdges(nodeId: string): ADEdge[] {
    return this.inEdgesByNode.get(nodeId) || [];
  }

  /**
   * Determine if an edge transfers security control / membership / GPO effect
   * during privilege escalation analysis.
   */
  private isEscalationTraversable(edge: ADEdge): boolean {
    const meta = getEdgeMeta(edge.type);
    if (meta.isControlEdge) {
      return true;
    }
    // Allow OU -> child Contains traversal (e.g., compromised GPO -> OU -> DC/Admin)
    // Exclude Domain -> OU Contains so paths don't bounce out of Domain root unnecessarily
    if (edge.type === 'Contains') {
      const src = this.nodeMap.get(edge.source);
      return src?.type === 'OU';
    }
    return false;
  }

  /**
   * Compute all transitive groups a principal belongs to via MemberOf edges.
   */
  getEffectiveGroups(nodeId: string): ADNode[] {
    const visited = new Set<string>();
    const queue = [nodeId];
    const groups: ADNode[] = [];

    while (queue.length > 0) {
      const curr = queue.shift()!;
      for (const edge of this.getOutEdges(curr)) {
        if (edge.type !== 'MemberOf') continue;
        if (visited.has(edge.target)) continue;
        visited.add(edge.target);
        const targetNode = this.nodeMap.get(edge.target);
        if (targetNode) {
          groups.push(targetNode);
          queue.push(edge.target);
        }
      }
    }
    return groups;
  }

  /**
   * Compute all effective members (direct + nested) of a Group.
   */
  getEffectiveMembers(groupId: string): ADNode[] {
    const visited = new Set<string>();
    const queue = [groupId];
    const members: ADNode[] = [];

    while (queue.length > 0) {
      const curr = queue.shift()!;
      for (const edge of this.getInEdges(curr)) {
        if (edge.type !== 'MemberOf') continue;
        if (visited.has(edge.source)) continue;
        visited.add(edge.source);
        const srcNode = this.nodeMap.get(edge.source);
        if (srcNode) {
          members.push(srcNode);
          if (srcNode.type === 'Group') {
            queue.push(edge.source);
          }
        }
      }
    }
    return members;
  }

  /**
   * Find all shortest escalation paths from non-Tier-0 enabled principals
   * (Users, Groups, Computers) to any Tier-0 target.
   */
  findEscalationPathsToTier0(maxDepth = 7, maxPaths = 40): EscalationPath[] {
    const tier0Ids = new Set<string>();
    for (const node of this.snapshot.nodes) {
      if (node.tier0) {
        tier0Ids.add(node.id);
      }
    }
    if (tier0Ids.size === 0) return [];

    // Also include direct members of Tier-0 groups as "already Tier-0" so we don't flag
    // legitimate Domain Admins merely having MemberOf -> Domain Admins as an escalation!
    const existingTier0Principals = new Set<string>(tier0Ids);
    for (const t0 of tier0Ids) {
      const node = this.nodeMap.get(t0);
      if (node?.type === 'Group') {
        for (const edge of this.getInEdges(t0)) {
          if (edge.type === 'MemberOf') {
            const member = this.nodeMap.get(edge.source);
            if (member?.tier0) {
              existingTier0Principals.add(member.id);
            }
          }
        }
      }
    }

    const paths: EscalationPath[] = [];

    // Run BFS from each non-Tier-0 principal that has an outgoing control edge or membership
    for (const startNode of this.snapshot.nodes) {
      if (existingTier0Principals.has(startNode.id)) continue;
      if (!['User', 'Group', 'Computer'].includes(startNode.type)) continue;
      if (!startNode.enabled) continue;
      // Skip broad default groups like Domain Users unless they directly have an ACL edge
      const sid = startNode.sid || '';
      if (sid.endsWith('-513') || sid.endsWith('-515')) {
        const hasAclOut = this.getOutEdges(startNode.id).some((e) => isDangerousAclEdge(e.type));
        if (!hasAclOut) continue;
      }

      const path = this.bfsToAnyTarget(startNode.id, tier0Ids, maxDepth, true);
      if (path) {
        // Ensure path includes at least one non-trivial edge (ACL / Delegation / non-tier0-to-tier0 membership)
        const hasRiskEdge = path.edgeIds.some((eid) => {
          const e = this.edgeMap.get(eid);
          if (!e) return false;
          return isDangerousAclEdge(e.type) || isDelegationEdge(e.type) || e.type === 'GPLink';
        });
        const directNonTier0Member =
          path.hops === 1 &&
          this.edgeMap.get(path.edgeIds[0])?.type === 'MemberOf';

        if (hasRiskEdge || directNonTier0Member) {
          paths.push(path);
        }
      }
    }

    // Sort shortest and most critical first, prefer User/Computer origins over intermediate groups when crowded
    paths.sort((a, b) => {
      if (a.hops !== b.hops) return a.hops - b.hops;
      const typeScore = (id: string) => {
        const t = this.nodeMap.get(id)?.type;
        return t === 'User' ? 0 : t === 'Computer' ? 1 : 2;
      };
      return typeScore(a.sourceId) - typeScore(b.sourceId);
    });

    return paths.slice(0, maxPaths);
  }

  /**
   * BFS from a single source to the nearest node in `targets`.
   */
  private bfsToAnyTarget(
    sourceId: string,
    targets: Set<string>,
    maxDepth: number,
    controlEdgesOnly: boolean,
  ): EscalationPath | null {
    interface QueueItem {
      nodeId: string;
      depth: number;
    }

    const visited = new Set<string>([sourceId]);
    const parent = new Map<string, { prevNode: string; edgeId: string }>();
    const queue: QueueItem[] = [{ nodeId: sourceId, depth: 0 }];

    while (queue.length > 0) {
      const { nodeId, depth } = queue.shift()!;
      if (depth >= maxDepth) continue;

      for (const edge of this.getOutEdges(nodeId)) {
        if (controlEdgesOnly && !this.isEscalationTraversable(edge)) continue;
        // Don't skip through disabled accounts mid-path unless target
        const nextNode = this.nodeMap.get(edge.target);
        if (!nextNode) continue;
        if (visited.has(edge.target)) continue;

        visited.add(edge.target);
        parent.set(edge.target, { prevNode: nodeId, edgeId: edge.id });

        if (targets.has(edge.target)) {
          return this.reconstructPath(sourceId, edge.target, parent);
        }

        queue.push({ nodeId: edge.target, depth: depth + 1 });
      }
    }
    return null;
  }

  /**
   * Find shortest path(s) between any two specific nodes (A -> B).
   */
  findShortestPaths(
    sourceId: string,
    targetId: string,
    controlOnly = false,
    maxPaths = 5,
    maxDepth = 8,
  ): EscalationPath[] {
    if (sourceId === targetId) return [];
    if (!this.nodeMap.has(sourceId) || !this.nodeMap.has(targetId)) return [];

    // Shortest path first via BFS, then bounded DFS for alternative short paths
    const shortest = this.bfsToAnyTarget(sourceId, new Set([targetId]), maxDepth, controlOnly);
    if (!shortest) return [];

    const results: EscalationPath[] = [shortest];
    const limitDepth = Math.min(maxDepth, shortest.hops + 1);
    const seenSigs = new Set<string>([shortest.edgeIds.join('|')]);

    const dfs = (curr: string, nodePath: string[], edgePath: string[], visited: Set<string>) => {
      if (results.length >= maxPaths) return;
      if (edgePath.length > limitDepth) return;
      if (curr === targetId && edgePath.length > 0) {
        const sig = edgePath.join('|');
        if (!seenSigs.has(sig)) {
          seenSigs.add(sig);
          results.push({
            id: `p_${sourceId}_${targetId}_${results.length + 1}`,
            sourceId,
            targetId,
            nodeIds: [...nodePath],
            edgeIds: [...edgePath],
            hops: edgePath.length,
          });
        }
        return;
      }

      for (const edge of this.getOutEdges(curr)) {
        if (controlOnly && !this.isEscalationTraversable(edge)) continue;
        if (visited.has(edge.target)) continue;
        visited.add(edge.target);
        nodePath.push(edge.target);
        edgePath.push(edge.id);
        dfs(edge.target, nodePath, edgePath, visited);
        edgePath.pop();
        nodePath.pop();
        visited.delete(edge.target);
      }
    };

    dfs(sourceId, [sourceId], [], new Set([sourceId]));
    return results;
  }

  private reconstructPath(
    sourceId: string,
    targetId: string,
    parent: Map<string, { prevNode: string; edgeId: string }>,
  ): EscalationPath {
    const nodeIds: string[] = [targetId];
    const edgeIds: string[] = [];
    let curr = targetId;
    while (curr !== sourceId) {
      const step = parent.get(curr);
      if (!step) break;
      edgeIds.unshift(step.edgeId);
      nodeIds.unshift(step.prevNode);
      curr = step.prevNode;
    }
    return {
      id: `path_${sourceId}_${targetId}`,
      sourceId,
      targetId,
      nodeIds,
      edgeIds,
      hops: edgeIds.length,
    };
  }

  /**
   * Expand inbound / outbound neighborhood around a node up to `depth` hops.
   */
  getNeighborhood(
    nodeId: string,
    direction: 'both' | 'in' | 'out' = 'both',
    depth = 1,
    maxNodes = 120,
  ): SubgraphResult {
    const nodeIds = new Set<string>([nodeId]);
    const edgeIds = new Set<string>();
    let frontier = [nodeId];

    for (let d = 0; d < depth && frontier.length > 0 && nodeIds.size < maxNodes; d++) {
      const nextFrontier: string[] = [];
      for (const curr of frontier) {
        const edgesToVisit: ADEdge[] = [];
        if (direction === 'out' || direction === 'both') {
          edgesToVisit.push(...this.getOutEdges(curr));
        }
        if (direction === 'in' || direction === 'both') {
          edgesToVisit.push(...this.getInEdges(curr));
        }

        // Prioritize ACL / Delegation / MemberOf over noisy Contains
        edgesToVisit.sort((a, b) => {
          const rank = (t: string) =>
            isDangerousAclEdge(t) ? 0 : isDelegationEdge(t) ? 1 : t === 'MemberOf' ? 2 : 3;
          return rank(a.type) - rank(b.type);
        });

        for (const edge of edgesToVisit) {
          const other = edge.source === curr ? edge.target : edge.source;
          if (!nodeIds.has(other)) {
            if (nodeIds.size >= maxNodes) break;
            nodeIds.add(other);
            nextFrontier.push(other);
          }
          edgeIds.add(edge.id);
        }
      }
      frontier = nextFrontier;
    }

    const center = this.nodeMap.get(nodeId);
    return {
      nodeIds: Array.from(nodeIds),
      edgeIds: Array.from(edgeIds),
      title: `节点关联视图：${center?.name || nodeId}`,
      description: `展示 ${center?.name || nodeId} 的 ${direction === 'in' ? '入向控制' : direction === 'out' ? '出向权限' : '双向关联'} 关系拓扑`,
    };
  }

  /**
   * Generate curated subgraphs for one-click security analysis presets.
   */
  getPresetSubgraph(
    presetId: 'tier0_paths' | 'dangerous_acls' | 'delegation' | 'gpo_ou' | 'tier0_core',
  ): SubgraphResult {
    const nodeIds = new Set<string>();
    const edgeIds = new Set<string>();

    if (presetId === 'tier0_paths') {
      const paths = this.findEscalationPathsToTier0(7, 30);
      for (const p of paths) {
        p.nodeIds.forEach((n) => nodeIds.add(n));
        p.edgeIds.forEach((e) => edgeIds.add(e));
      }
      return {
        nodeIds: Array.from(nodeIds),
        edgeIds: Array.from(edgeIds),
        title: '通往 Tier-0 的权限提升路径',
        description: `发现 ${paths.length} 条从非特权主体到核心 Tier-0 资产的可达控制链路`,
      };
    }

    if (presetId === 'dangerous_acls') {
      return this.getDangerousAclSubgraph({
        hideOwns: true,
        limit: 25,
      });
    }

    if (presetId === 'delegation') {
      for (const node of this.snapshot.nodes) {
        if (
          (node.properties.unconstrainedDelegation && !node.properties.isDC) ||
          node.properties.trustedToAuthForDelegation ||
          (Array.isArray(node.properties.allowedToDelegateTo) &&
            node.properties.allowedToDelegateTo.length > 0)
        ) {
          nodeIds.add(node.id);
        }
      }
      for (const edge of this.snapshot.edges) {
        if (isDelegationEdge(edge.type) || edge.type === 'WriteAllowedToAct') {
          edgeIds.add(edge.id);
          nodeIds.add(edge.source);
          nodeIds.add(edge.target);
        }
      }
      return {
        nodeIds: Array.from(nodeIds),
        edgeIds: Array.from(edgeIds),
        title: 'Kerberos 委派与 RBCD 拓扑',
        description: '展示非域控无约束委派、约束委派与基于资源的约束委派 (RBCD) 关系',
      };
    }

    if (presetId === 'gpo_ou') {
      for (const node of this.snapshot.nodes) {
        if (node.type === 'Domain' || node.type === 'OU' || node.type === 'GPO') {
          nodeIds.add(node.id);
        }
      }
      for (const edge of this.snapshot.edges) {
        if (edge.type === 'GPLink' || (edge.type === 'Contains' && nodeIds.has(edge.target))) {
          edgeIds.add(edge.id);
          nodeIds.add(edge.source);
          nodeIds.add(edge.target);
        }
        // Include anyone with dangerous ACL onto a GPO or OU
        if (
          isDangerousAclEdge(edge.type) &&
          (this.nodeMap.get(edge.target)?.type === 'GPO' ||
            this.nodeMap.get(edge.target)?.type === 'OU')
        ) {
          edgeIds.add(edge.id);
          nodeIds.add(edge.source);
          nodeIds.add(edge.target);
        }
      }
      return {
        nodeIds: Array.from(nodeIds),
        edgeIds: Array.from(edgeIds),
        title: 'GPO 与组织单位 (OU) 管控链',
        description: '展示域结构、GPO 策略链接以及对 GPO/OU 拥有修改权限的主体',
      };
    }

    // tier0_core
    for (const node of this.snapshot.nodes) {
      if (node.tier0 || node.type === 'Trust') {
        nodeIds.add(node.id);
      }
    }
    for (const edge of this.snapshot.edges) {
      if (nodeIds.has(edge.source) && nodeIds.has(edge.target)) {
        edgeIds.add(edge.id);
      } else if (nodeIds.has(edge.target) && (isDangerousAclEdge(edge.type) || edge.type === 'MemberOf')) {
        edgeIds.add(edge.id);
        nodeIds.add(edge.source);
      }
    }
    return {
      nodeIds: Array.from(nodeIds),
      edgeIds: Array.from(edgeIds),
      title: 'Tier-0 核心高价值资产与信任边界',
      description: '展示域控、Domain Admins、核心 GPO、域信任以及直接关联主体',
    };
  }

  /**
   * Summarize principals holding dangerous ACL edges, sorted by count & criticality.
   */
  getAclPrincipalSummary(opts: Pick<AclSubgraphOptions, 'hideOwns' | 'directOnly' | 'criticalOnly' | 'tier0TargetsOnly'> = {}): AclPrincipalStat[] {
    const map = new Map<string, AclPrincipalStat>();
    for (const edge of this.snapshot.edges) {
      if (!isDangerousAclEdge(edge.type)) continue;
      if (opts.hideOwns && edge.type === 'Owns') continue;
      if (opts.directOnly && edge.properties.inherited) continue;
      if (opts.criticalOnly && !CRITICAL_ACL_TYPES.has(edge.type)) continue;
      const target = this.nodeMap.get(edge.target);
      if (opts.tier0TargetsOnly && !target?.tier0) continue;

      const src = this.nodeMap.get(edge.source);
      if (!src) continue;
      let stat = map.get(src.id);
      if (!stat) {
        stat = {
          id: src.id,
          name: src.name,
          type: src.type,
          edgeCount: 0,
          criticalCount: 0,
        };
        map.set(src.id, stat);
      }
      stat.edgeCount++;
      if (CRITICAL_ACL_TYPES.has(edge.type) || target?.tier0) {
        stat.criticalCount++;
      }
    }
    return Array.from(map.values()).sort(
      (a, b) => b.criticalCount - a.criticalCount || b.edgeCount - a.edgeCount || a.name.localeCompare(b.name),
    );
  }

  /**
   * Build a clean, risk-prioritized ACL control subgraph that stays legible
   * even on large production Active Directory snapshots with hundreds of ACLs.
   */
  getDangerousAclSubgraph(opts: AclSubgraphOptions = {}): SubgraphResult {
    const {
      criticalOnly = false,
      directOnly = false,
      hideOwns = true,
      tier0TargetsOnly = false,
      sourceId = '',
      limit = 25,
    } = opts;

    const candidates: { edge: ADEdge; score: number }[] = [];
    for (const edge of this.snapshot.edges) {
      if (!isDangerousAclEdge(edge.type)) continue;
      if (hideOwns && edge.type === 'Owns') continue;
      if (directOnly && edge.properties.inherited) continue;
      if (criticalOnly && !CRITICAL_ACL_TYPES.has(edge.type)) continue;
      if (sourceId && edge.source !== sourceId) continue;
      const target = this.nodeMap.get(edge.target);
      if (tier0TargetsOnly && !target?.tier0) continue;

      candidates.push({ edge, score: aclPriorityScore(edge, target) });
    }

    candidates.sort((a, b) => b.score - a.score);
    const totalMatched = candidates.length;
    const selected = limit > 0 ? candidates.slice(0, limit) : candidates;

    const nodeIds = new Set<string>();
    const edgeIds = new Set<string>();
    for (const { edge } of selected) {
      edgeIds.add(edge.id);
      nodeIds.add(edge.source);
      nodeIds.add(edge.target);
    }

    const srcNode = sourceId ? this.nodeMap.get(sourceId) : undefined;
    const title = srcNode
      ? `高危 ACL 聚焦：${srcNode.name.split('@')[0]}`
      : '高危 DACL 权限控制拓扑';
    const descParts: string[] = [];
    if (limit > 0 && totalMatched > limit) {
      descParts.push(`按风险优先级展示 Top ${selected.length} / 共 ${totalMatched} 条高危 ACL`);
    } else {
      descParts.push(`共匹配 ${totalMatched} 条高危 ACL 控制关系`);
    }
    descParts.push('点击任意节点可按需“展开入向/出向”');

    return {
      nodeIds: Array.from(nodeIds),
      edgeIds: Array.from(edgeIds),
      title,
      description: descParts.join(' · '),
      totalMatchedEdges: totalMatched,
    };
  }

  /**
   * Fuzzy search nodes by name, sAMAccountName, displayName, SID, or DN.
   */
  searchNodes(query: string, limit = 25): ADNode[] {
    const q = query.trim().toLowerCase();
    if (!q) return this.snapshot.nodes.slice(0, limit);

    const scored: { node: ADNode; score: number }[] = [];
    for (const node of this.snapshot.nodes) {
      const name = node.name.toLowerCase();
      const sam = String(node.properties.samAccountName || '').toLowerCase();
      const display = String(node.properties.displayName || '').toLowerCase();
      const sid = (node.sid || '').toLowerCase();
      const desc = String(node.properties.description || '').toLowerCase();

      let score = 0;
      if (name === q || sam === q) score = 100;
      else if (name.startsWith(q) || sam.startsWith(q)) score = 80;
      else if (name.includes(q) || sam.includes(q)) score = 60;
      else if (display.includes(q)) score = 50;
      else if (sid.includes(q)) score = 40;
      else if (desc.includes(q)) score = 25;

      if (score > 0) {
        if (node.tier0) score += 5;
        scored.push({ node, score });
      }
    }

    scored.sort((a, b) => b.score - a.score || a.node.name.localeCompare(b.node.name));
    return scored.slice(0, limit).map((s) => s.node);
  }
}
