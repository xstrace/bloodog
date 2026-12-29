import type { ADEdge, ADNode, ADSnapshot } from '../types/snapshot';
import { isDangerousAclEdge, isDelegationEdge } from './edgeMeta';
import { ADGraphEngine } from './graphEngine';
import { runSecurityAudit } from './riskRules';

export interface NodeDrift {
  node: ADNode;
  changes: string[];
}

export interface ADSnapshotDiffResult {
  baselineDomain: string;
  currentDomain: string;
  baselineTime: string;
  currentTime: string;
  baselineScore: number;
  currentScore: number;
  scoreDelta: number;
  addedNodes: ADNode[];
  removedNodes: ADNode[];
  modifiedNodes: NodeDrift[];
  addedDangerousEdges: Array<{ edge: ADEdge; sourceName: string; targetName: string }>;
  removedDangerousEdges: Array<{ edge: ADEdge; sourceName: string; targetName: string }>;
  addedTier0Members: Array<{ memberName: string; groupName: string; memberId: string; groupId: string }>;
  removedTier0Members: Array<{ memberName: string; groupName: string; memberId: string; groupId: string }>;
  baselineTier0PathCount: number;
  currentTier0PathCount: number;
}

export function compareADSnapshots(
  baseline: ADSnapshot,
  current: ADSnapshot,
): ADSnapshotDiffResult {
  const baseEngine = new ADGraphEngine(baseline);
  const currEngine = new ADGraphEngine(current);
  const baseAudit = runSecurityAudit(baseEngine);
  const currAudit = runSecurityAudit(currEngine);

  const addedNodes: ADNode[] = [];
  const removedNodes: ADNode[] = [];
  const modifiedNodes: NodeDrift[] = [];

  for (const n of current.nodes) {
    const prev = baseEngine.getNode(n.id);
    if (!prev) {
      addedNodes.push(n);
      continue;
    }
    const changes: string[] = [];
    if (prev.enabled !== n.enabled) {
      changes.push(n.enabled ? '账号状态：禁用 → 启用' : '账号状态：启用 → 禁用');
    }
    if (prev.tier0 !== n.tier0) {
      changes.push(n.tier0 ? '资产级别：晋升为 Tier-0' : '资产级别：移出 Tier-0');
    }
    if (Boolean(prev.properties.hasSpn) !== Boolean(n.properties.hasSpn)) {
      changes.push(n.properties.hasSpn ? '新增 SPN 配置 (Kerberoasting 风险)' : '移除了 SPN 配置');
    }
    if (Boolean(prev.properties.dontReqPreauth) !== Boolean(n.properties.dontReqPreauth)) {
      changes.push(n.properties.dontReqPreauth ? '关闭了 Kerberos 预认证 (AS-REP 风险)' : '已恢复 Kerberos 预认证');
    }
    if (
      Boolean(prev.properties.unconstrainedDelegation) !==
      Boolean(n.properties.unconstrainedDelegation)
    ) {
      changes.push(
        n.properties.unconstrainedDelegation ? '新增无约束委派配置' : '已关闭无约束委派',
      );
    }
    if (
      Boolean(prev.properties.trustedToAuthForDelegation) !==
      Boolean(n.properties.trustedToAuthForDelegation)
    ) {
      changes.push(
        n.properties.trustedToAuthForDelegation ? '开启了协议转换约束委派' : '关闭了协议转换约束委派',
      );
    }
    if (changes.length > 0) {
      modifiedNodes.push({ node: n, changes });
    }
  }

  for (const n of baseline.nodes) {
    if (!currEngine.getNode(n.id)) {
      removedNodes.push(n);
    }
  }

  const edgeSig = (e: ADEdge) => `${e.source}|${e.type}|${e.target}`;
  const baseEdgeSet = new Set(baseline.edges.map(edgeSig));
  const currEdgeSet = new Set(current.edges.map(edgeSig));

  const addedDangerousEdges: ADSnapshotDiffResult['addedDangerousEdges'] = [];
  const removedDangerousEdges: ADSnapshotDiffResult['removedDangerousEdges'] = [];
  const addedTier0Members: ADSnapshotDiffResult['addedTier0Members'] = [];
  const removedTier0Members: ADSnapshotDiffResult['removedTier0Members'] = [];

  for (const e of current.edges) {
    if (baseEdgeSet.has(edgeSig(e))) continue;
    const src = currEngine.getNode(e.source);
    const dst = currEngine.getNode(e.target);
    if (isDangerousAclEdge(e.type) || isDelegationEdge(e.type) || e.type === 'GPLink') {
      addedDangerousEdges.push({
        edge: e,
        sourceName: src?.name || e.source,
        targetName: dst?.name || e.target,
      });
    }
    if (e.type === 'MemberOf' && dst?.tier0) {
      addedTier0Members.push({
        memberName: src?.name || e.source,
        groupName: dst.name,
        memberId: e.source,
        groupId: e.target,
      });
    }
  }

  for (const e of baseline.edges) {
    if (currEdgeSet.has(edgeSig(e))) continue;
    const src = baseEngine.getNode(e.source);
    const dst = baseEngine.getNode(e.target);
    if (isDangerousAclEdge(e.type) || isDelegationEdge(e.type) || e.type === 'GPLink') {
      removedDangerousEdges.push({
        edge: e,
        sourceName: src?.name || e.source,
        targetName: dst?.name || e.target,
      });
    }
    if (e.type === 'MemberOf' && dst?.tier0) {
      removedTier0Members.push({
        memberName: src?.name || e.source,
        groupName: dst.name,
        memberId: e.source,
        groupId: e.target,
      });
    }
  }

  return {
    baselineDomain: baseline.metadata.domain,
    currentDomain: current.metadata.domain,
    baselineTime: baseline.metadata.collectedAt,
    currentTime: current.metadata.collectedAt,
    baselineScore: baseAudit.posture.score,
    currentScore: currAudit.posture.score,
    scoreDelta: currAudit.posture.score - baseAudit.posture.score,
    addedNodes,
    removedNodes,
    modifiedNodes,
    addedDangerousEdges,
    removedDangerousEdges,
    addedTier0Members,
    removedTier0Members,
    baselineTier0PathCount: baseAudit.tier0Paths.length,
    currentTier0PathCount: currAudit.tier0Paths.length,
  };
}

/**
 * Create a realistic simulated "7 days ago" baseline snapshot from the current snapshot
 * so users can test AD Snapshot Diff immediately without needing two real domain captures.
 */
export function createSimulatedBaseline(current: ADSnapshot): ADSnapshot {
  const clone: ADSnapshot = JSON.parse(JSON.stringify(current));
  const sevenDaysAgo = new Date(
    (Date.parse(current.metadata.collectedAt) || Date.now()) - 7 * 86400000,
  ).toISOString();
  clone.metadata.collectedAt = sevenDaysAgo;

  // Simulate that 7 days ago, DCSync and WriteDacl on IT-Tier1-Admins did NOT exist yet,
  // and ext_vendor01 didn't have AS-REP disabled yet (so current shows clear security regressions!).
  clone.edges = clone.edges.filter(
    (e) =>
      e.type !== 'DCSync' &&
      e.type !== 'WriteDacl' &&
      e.type !== 'WriteKeyCredentialLink',
  );
  for (const n of clone.nodes) {
    if (n.properties?.samAccountName === 'ext_vendor01') {
      n.properties.dontReqPreauth = false;
    }
    if (n.properties?.samAccountName === 'adm_former_cto') {
      n.enabled = true;
    }
  }
  return clone;
}
