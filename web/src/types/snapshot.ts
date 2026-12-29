export type NodeType =
  | 'Domain'
  | 'User'
  | 'Computer'
  | 'Group'
  | 'OU'
  | 'GPO'
  | 'Trust';

export type EdgeType =
  | 'MemberOf'
  | 'Contains'
  | 'GPLink'
  | 'Trusts'
  | 'GenericAll'
  | 'WriteDacl'
  | 'WriteOwner'
  | 'GenericWrite'
  | 'AllExtendedRights'
  | 'ForceChangePassword'
  | 'WriteMembers'
  | 'AddSelf'
  | 'WriteSPN'
  | 'WriteKeyCredentialLink'
  | 'WriteAllowedToAct'
  | 'WriteGPLink'
  | 'DCSync'
  | 'ReadLAPSPassword'
  | 'Owns'
  | 'AllowedToDelegate'
  | 'AllowedToAct'
  | string;

export interface ADNode {
  id: string;
  type: NodeType;
  name: string;
  distinguishedName: string;
  sid: string | null;
  enabled: boolean;
  tier0: boolean;
  properties: Record<string, any>;
}

export interface ADEdge {
  id: string;
  source: string;
  target: string;
  type: EdgeType;
  properties: Record<string, any>;
}

export interface SnapshotMetadata {
  tool: string;
  collectedAt: string;
  durationSeconds?: number;
  domain: string;
  domainSid: string;
  baseDn: string;
  dcHost: string;
  readOnly: boolean;
  collectionMode: 'ldap' | 'mock' | string;
  warnings?: string[];
}

export interface ADSnapshot {
  schemaVersion: string;
  metadata: SnapshotMetadata;
  nodes: ADNode[];
  edges: ADEdge[];
}

export type RiskSeverity = 'critical' | 'high' | 'medium' | 'low';

export type RiskCategory =
  | 'privilege_path'
  | 'acl'
  | 'kerberos'
  | 'delegation'
  | 'hygiene'
  | 'trust_gpo';

export interface EscalationPath {
  id: string;
  sourceId: string;
  targetId: string;
  nodeIds: string[];
  edgeIds: string[];
  hops: number;
}

export interface RiskFinding {
  id: string;
  ruleId: string;
  title: string;
  severity: RiskSeverity;
  category: RiskCategory;
  summary: string;
  impact: string;
  remediation: string[];
  affectedNodeIds: string[];
  highlightEdgeIds: string[];
  paths?: EscalationPath[];
}

export interface PostureSummary {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  countsBySeverity: Record<RiskSeverity, number>;
  countsByCategory: Record<RiskCategory, number>;
  countsByNodeType: Record<NodeType, number>;
  enabledUsers: number;
  disabledUsers: number;
  dcCount: number;
  tier0Count: number;
  exposedTier0Principals: number;
  aclEdgeCount: number;
  delegationEdgeCount: number;
}

export interface GraphFocusRequest {
  mode:
    | 'preset'
    | 'node'
    | 'path_query'
    | 'finding'
    | 'custom_subgraph';
  presetId?:
    | 'tier0_paths'
    | 'dangerous_acls'
    | 'delegation'
    | 'gpo_ou'
    | 'tier0_core';
  nodeId?: string;
  sourceId?: string;
  targetId?: string;
  findingId?: string;
  nodeIds?: string[];
  edgeIds?: string[];
  label?: string;
}

export type AppView = 'dashboard' | 'global' | 'graph' | 'risks' | 'assets' | 'diff';
