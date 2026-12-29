import type { EdgeType, RiskSeverity } from '../types/snapshot';

export interface EdgeMeta {
  type: string;
  label: string;
  category: 'acl' | 'delegation' | 'membership' | 'structure' | 'trust';
  severity: RiskSeverity | 'info';
  color: string;
  description: string;
  remediation: string;
  isControlEdge: boolean;
}

const DEFAULT_EDGE_META: EdgeMeta = {
  type: 'Unknown',
  label: '关联关系',
  category: 'structure',
  severity: 'info',
  color: '#64748b',
  description: 'Active Directory 对象间的目录关系。',
  remediation: '核查该对象关联是否符合最小权限原则。',
  isControlEdge: false,
};

export const EDGE_METADATA: Record<string, EdgeMeta> = {
  DCSync: {
    type: 'DCSync',
    label: 'DCSync (域复制)',
    category: 'acl',
    severity: 'critical',
    color: '#f43f5e',
    description:
      '持有域根对象的 DS-Replication-Get-Changes 与 Get-Changes-All 权限，可直接模拟域控同步域内所有账户凭证哈希。',
    remediation:
      '立即在域根安全描述符 (DACL) 中移除非域控、非专职同步服务的复制权限，仅保留 Domain Controllers 及必要同步账号。',
    isControlEdge: true,
  },
  GenericAll: {
    type: 'GenericAll',
    label: 'GenericAll (完全控制)',
    category: 'acl',
    severity: 'critical',
    color: '#f43f5e',
    description:
      '对目标对象拥有完全控制权，可修改密码、添加组成员、修改 ACL、写入 SPN 或修改 GPO 配置。',
    remediation:
      '收回非管理员主体的 GenericAll 权限，按实际运维需求拆分为最小化颗粒度权限。',
    isControlEdge: true,
  },
  WriteDacl: {
    type: 'WriteDacl',
    label: 'WriteDacl (修改权限)',
    category: 'acl',
    severity: 'critical',
    color: '#fb7185',
    description:
      '允许修改目标对象的 DACL 访问控制列表，可将自身添加为完全控制 (GenericAll) 主体。',
    remediation:
      '审计并移除非 Tier-0 主体对敏感对象的 WriteDacl 授权，确认对象是否开启继承保护。',
    isControlEdge: true,
  },
  WriteOwner: {
    type: 'WriteOwner',
    label: 'WriteOwner (修改所有者)',
    category: 'acl',
    severity: 'critical',
    color: '#fb7185',
    description:
      '允许更改目标对象的所有者 (Owner)，成为所有者后将隐式获得修改该对象 DACL 的能力。',
    remediation:
      '撤销不必要的 WriteOwner 权限，并将高价值对象所有者恢复为 Domain Admins 或 BUILTIN\\Administrators。',
    isControlEdge: true,
  },
  Owns: {
    type: 'Owns',
    label: 'Owns (对象所有者)',
    category: 'acl',
    severity: 'high',
    color: '#f97316',
    description:
      '作为目标 AD 对象的所有者，默认有权修改该对象的 DACL 从而授予自己完全控制权。',
    remediation:
      '将敏感用户、组、计算机或 GPO 的 Owner 重置为 Domain Admins 或内置管理员组。',
    isControlEdge: true,
  },
  AllExtendedRights: {
    type: 'AllExtendedRights',
    label: 'AllExtendedRights (全部扩展权限)',
    category: 'acl',
    severity: 'critical',
    color: '#f43f5e',
    description:
      '包含所有扩展控制权（对用户包含强制改密，对域包含域复制，对计算机可能包含 LAPS 读取）。',
    remediation:
      '移除宽泛的 AllExtendedRights，仅授予业务所需的单个具体扩展权限 GUID。',
    isControlEdge: true,
  },
  GenericWrite: {
    type: 'GenericWrite',
    label: 'GenericWrite (写入属性)',
    category: 'acl',
    severity: 'high',
    color: '#f97316',
    description:
      '允许修改目标对象的非受保护属性（对用户可写 SPN/登录脚本，对组可改成员，对 GPO 可改策略内容）。',
    remediation:
      '限制 GenericWrite 授权范围，尤其是针对服务账号、特权组和链接至核心 OU 的 GPO。',
    isControlEdge: true,
  },
  WriteMembers: {
    type: 'WriteMembers',
    label: 'WriteMembers (修改组成员)',
    category: 'acl',
    severity: 'high',
    color: '#f97316',
    description:
      '允许向目标安全组添加或移除成员，若目标为高权限组则可直接导致权限提升。',
    remediation:
      '审查高权限安全组的成员管理委派，确保仅受控的 Tier-0 管理员或审批系统可修改成员。',
    isControlEdge: true,
  },
  AddSelf: {
    type: 'AddSelf',
    label: 'AddSelf (自助加组)',
    category: 'acl',
    severity: 'high',
    color: '#f97316',
    description: '允许主体将自身直接加入到目标安全组中。',
    remediation: '取消非公开自助群组的 Self-Write member 权限。',
    isControlEdge: true,
  },
  ForceChangePassword: {
    type: 'ForceChangePassword',
    label: 'ForceChangePassword (强制改密)',
    category: 'acl',
    severity: 'high',
    color: '#f97316',
    description:
      '无需知道原密码即可强制重置目标用户的密码，从而接管该账号身份。',
    remediation:
      '严格隔离 Helpdesk 的密码重置委派范围，严禁将其应用至运维人员或 Tier-0 账号所在 OU。',
    isControlEdge: true,
  },
  WriteSPN: {
    type: 'WriteSPN',
    label: 'WriteSPN (修改 SPN)',
    category: 'acl',
    severity: 'high',
    color: '#f59e0b',
    description:
      '允许为目标账号写入 ServicePrincipalName，使其面临针对性 Kerberoasting 离线破解风险。',
    remediation: '回收非必要的 validated write SPN 权限，定期审计账号 SPN 变更。',
    isControlEdge: true,
  },
  WriteKeyCredentialLink: {
    type: 'WriteKeyCredentialLink',
    label: 'WriteKeyCredentialLink (影子凭证)',
    category: 'acl',
    severity: 'high',
    color: '#f43f5e',
    description:
      '允许修改 msDS-KeyCredentialLink 属性，可注入公钥凭证 (Shadow Credentials) 通过 PKINIT 接管目标身份。',
    remediation:
      '收回非 Key Admins 主体对 msDS-KeyCredentialLink 的写入权限。',
    isControlEdge: true,
  },
  WriteAllowedToAct: {
    type: 'WriteAllowedToAct',
    label: 'WriteAllowedToAct (配置 RBCD)',
    category: 'acl',
    severity: 'high',
    color: '#f97316',
    description:
      '允许修改目标主机的 msDS-AllowedToActOnBehalfOfOtherIdentity 属性，从而配置基于资源的约束委派。',
    remediation:
      '严格限制非服务器管理员修改计算机对象 RBCD 属性的权限，并将域 MachineAccountQuota 设为 0。',
    isControlEdge: true,
  },
  WriteGPLink: {
    type: 'WriteGPLink',
    label: 'WriteGPLink (修改 GPO 链接)',
    category: 'acl',
    severity: 'high',
    color: '#f97316',
    description:
      '允许向目标 OU 或域根链接新的组策略对象，从而间接控制该容器下的所有用户与计算机。',
    remediation: '仅允许 Tier-0 域管理员管理核心 OU 与域根的 gPLink 属性。',
    isControlEdge: true,
  },
  ReadLAPSPassword: {
    type: 'ReadLAPSPassword',
    label: 'ReadLAPSPassword (读取 LAPS 密码)',
    category: 'acl',
    severity: 'medium',
    color: '#eab308',
    description:
      '允许读取目标主机由 LAPS 托管的本地管理员明文密码，可获取该主机的本地管理员权限。',
    remediation:
      '核查 LAPS 读取权限授权组，严禁授权给 Authenticated Users、Domain Users 等宽泛群体。',
    isControlEdge: false,
  },
  AllowedToDelegate: {
    type: 'AllowedToDelegate',
    label: 'AllowedToDelegate (约束委派)',
    category: 'delegation',
    severity: 'high',
    color: '#fb923c',
    description:
      '源主体被允许代表其他域用户向目标主体的指定 SPN 服务发起 Kerberos 委派认证。',
    remediation:
      '避免开启协议转换 (Any authentication protocol)，对高权限账号勾选“此账户敏感且不能被委派”或加入 Protected Users 组。',
    isControlEdge: true,
  },
  AllowedToAct: {
    type: 'AllowedToAct',
    label: 'AllowedToAct (RBCD 委派)',
    category: 'delegation',
    severity: 'high',
    color: '#fb923c',
    description:
      '目标主机配置了基于资源的约束委派 (RBCD)，信任源主体代表用户向自己发起身份委派。',
    remediation:
      '确认该 RBCD 关系是否为预期业务配置，清除未授权的 msDS-AllowedToActOnBehalfOfOtherIdentity 条目。',
    isControlEdge: true,
  },
  MemberOf: {
    type: 'MemberOf',
    label: 'MemberOf (组成员)',
    category: 'membership',
    severity: 'info',
    color: '#38bdf8',
    description: '主体属于目标安全组，将继承该安全组拥有的全部目录权限与角色。',
    remediation: '定期清理冗余嵌套组成员，遵循角色最小权限与分级管理 (Tiering)。',
    isControlEdge: true,
  },
  GPLink: {
    type: 'GPLink',
    label: 'GPLink (策略应用)',
    category: 'structure',
    severity: 'info',
    color: '#ec4899',
    description: '组策略对象 (GPO) 已链接到目标域或 OU，其配置将生效于容器内的对象。',
    remediation: '确保影响 Tier-0 资产或域控的 GPO 权限严格收敛至域管理员。',
    isControlEdge: true,
  },
  Contains: {
    type: 'Contains',
    label: 'Contains (包含)',
    category: 'structure',
    severity: 'info',
    color: '#34d399',
    description: '域或 OU 容器包含该下级对象，链接至上级容器的 GPO 与可继承 ACL 会向下传递。',
    remediation: '合理规划 Tier-0 / Tier-1 / Tier-2 独立 OU 结构，避免混放高危与普通资产。',
    isControlEdge: false,
  },
  Trusts: {
    type: 'Trusts',
    label: 'Trusts (域信任)',
    category: 'trust',
    severity: 'info',
    color: '#14b8a6',
    description: '域之间存在信任关系，允许跨域身份认证或资源访问。',
    remediation: '对外部域/跨林信任启用 SID Filtering、Selective Authentication 并禁用 TGT 委派。',
    isControlEdge: false,
  },
};

export function getEdgeMeta(type: EdgeType): EdgeMeta {
  return EDGE_METADATA[type] || { ...DEFAULT_EDGE_META, type, label: type };
}

export function isDangerousAclEdge(type: EdgeType): boolean {
  const meta = getEdgeMeta(type);
  return meta.category === 'acl' && meta.severity !== 'info';
}

export function isDelegationEdge(type: EdgeType): boolean {
  return type === 'AllowedToDelegate' || type === 'AllowedToAct';
}
