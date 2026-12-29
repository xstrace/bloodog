import type {
  ADNode,
  EscalationPath,
  NodeType,
  PostureSummary,
  RiskCategory,
  RiskFinding,
  RiskSeverity,
} from '../types/snapshot';
import { isDangerousAclEdge, isDelegationEdge } from './edgeMeta';
import type { ADGraphEngine } from './graphEngine';

const DAY_MS = 24 * 60 * 60 * 1000;

function daysSince(iso: string | null | undefined, refMs: number): number | null {
  if (!iso) return null;
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return null;
  return Math.floor((refMs - ts) / DAY_MS);
}

const EOL_OS_PATTERNS = [
  /windows\s*(2000|xp|vista|7|8(\.1)?)/i,
  /server\s*(2003|2008|2012)/i,
];

function isEolOs(osName: string | undefined): boolean {
  if (!osName) return false;
  return EOL_OS_PATTERNS.some((re) => re.test(osName));
}

export interface AuditResult {
  findings: RiskFinding[];
  posture: PostureSummary;
  nodeRiskMap: Map<string, RiskFinding[]>;
  tier0Paths: EscalationPath[];
}

export function runSecurityAudit(engine: ADGraphEngine): AuditResult {
  const { snapshot } = engine;
  const refMs = Date.parse(snapshot.metadata.collectedAt) || Date.now();
  const findings: RiskFinding[] = [];

  // 1. Escalation Paths to Tier-0
  const tier0Paths = engine.findEscalationPathsToTier0(7, 40);
  if (tier0Paths.length > 0) {
    const affectedNodes = new Set<string>();
    const highlightEdges = new Set<string>();
    for (const p of tier0Paths) {
      p.nodeIds.forEach((n) => affectedNodes.add(n));
      p.edgeIds.forEach((e) => highlightEdges.add(e));
    }
    const sourcePrincipals = new Set(tier0Paths.map((p) => p.sourceId));
    findings.push({
      id: 'finding-tier0-paths',
      ruleId: 'BD-001',
      title: `存在 ${tier0Paths.length} 条通往 Tier-0 核心资产的权限提升路径`,
      severity: 'critical',
      category: 'privilege_path',
      summary: `检测到 ${sourcePrincipals.size} 个非 Tier-0 主体可通过嵌套组、越权 ACL 或 GPO 控制链路间接接管域控/域管理员等 Tier-0 高价值目标。`,
      impact:
        '一旦路径起点的普通账号、运维账号或服务账号被攻陷，攻击者可沿路径逐步提权直至控制整个 Active Directory 域。',
      remediation: [
        '优先斩断路径中“跨层级”的高危 ACL 边（如 WriteDacl、GenericAll、WriteMembers、ForceChangePassword）。',
        '实施 AD 分层管理模型 (Tiering Model)，确保 Tier-1/Tier-2 账号和组不具备对 Tier-0 资产或 GPO 的写入权。',
        '对必须保留的高权限账号启用 Protected Users 安全组及独立跳板机登录策略。',
      ],
      affectedNodeIds: Array.from(affectedNodes),
      highlightEdgeIds: Array.from(highlightEdges),
      paths: tier0Paths,
    });
  }

  // 2. Non-Admin DCSync Rights on Domain Root
  const dcsyncEdges = snapshot.edges.filter((e) => {
    if (e.type !== 'DCSync') return false;
    const src = engine.getNode(e.source);
    return src && !src.tier0;
  });
  if (dcsyncEdges.length > 0) {
    findings.push({
      id: 'finding-dcsync',
      ruleId: 'BD-002',
      title: `非核心管理员主体持有域复制 (DCSync) 权限 (${dcsyncEdges.length})`,
      severity: 'critical',
      category: 'acl',
      summary:
        '发现非 Tier-0 账号或组在域根对象上同时拥有 DS-Replication-Get-Changes 与 Get-Changes-All 权限。',
      impact:
        '持有 DCSync 权限的主体可直接向域控发起目录复制请求，导出域内所有用户（含 krbtgt 与 Domain Admins）的凭证哈希，等效于全域接管。',
      remediation: [
        '核查上述账号是否为合法的 Azure AD Connect / 目录同步账户，若为历史遗留账号请立即移除其域根复制 ACE。',
        '在域控安全日志中启用目录服务访问审计，监控异常的目录复制事件 (Event ID 4662)。',
      ],
      affectedNodeIds: Array.from(new Set(dcsyncEdges.flatMap((e) => [e.source, e.target]))),
      highlightEdgeIds: dcsyncEdges.map((e) => e.id),
    });
  }

  // 3. Tier-0 GPO Over-Privileged Modification
  const gpoRiskEdges = snapshot.edges.filter((e) => {
    if (!isDangerousAclEdge(e.type)) return false;
    const target = engine.getNode(e.target);
    const src = engine.getNode(e.source);
    return target?.type === 'GPO' && src && !src.tier0;
  });
  if (gpoRiskEdges.length > 0) {
    const hasTier0Gpo = gpoRiskEdges.some((e) => engine.getNode(e.target)?.tier0);
    findings.push({
      id: 'finding-gpo-acl',
      ruleId: 'BD-003',
      title: `组策略对象 (GPO) 存在越权修改风险 (${gpoRiskEdges.length} 条权限)`,
      severity: hasTier0Gpo ? 'critical' : 'high',
      category: 'trust_gpo',
      summary:
        '非域管主体对已链接至域或 OU（包含核心域控 GPO）的组策略对象拥有 GenericWrite / GenericAll / WriteOwner 等修改权限。',
      impact:
        '修改 GPO 可向受影响 OU 下的所有服务器或域控制器下发计划任务、启动脚本或本地管理员策略，实现批量接管。',
      remediation: [
        '在组策略管理控制台 (GPMC) 的“委派”选项卡中移除非授权团队对核心 GPO 的编辑与所有权权限。',
        '为 Default Domain Policy 与 Default Domain Controllers Policy 启用定期 ACL 基线核查。',
      ],
      affectedNodeIds: Array.from(new Set(gpoRiskEdges.flatMap((e) => [e.source, e.target]))),
      highlightEdgeIds: gpoRiskEdges.map((e) => e.id),
    });
  }

  // 4. Unconstrained Delegation on Non-DC Computers / Users
  const unconstrainedNodes = snapshot.nodes.filter(
    (n) =>
      n.enabled &&
      n.properties.unconstrainedDelegation === true &&
      !n.properties.isDC,
  );
  if (unconstrainedNodes.length > 0) {
    findings.push({
      id: 'finding-unconstrained-delegation',
      ruleId: 'BD-004',
      title: `非域控对象启用了无约束 Kerberos 委派 (${unconstrainedNodes.length})`,
      severity: 'critical',
      category: 'delegation',
      summary:
        '检测到非域控制器主机或账号设置了 TRUSTED_FOR_DELEGATION 标志。',
      impact:
        '任何访问该主机的域用户（包括高权限管理员）都会将其 Kerberos TGT 票据缓存在该主机内存中，主机一旦失陷将导致全域票据泄露。',
      remediation: [
        '在 ADUC 计算机属性的“委派”选项卡中关闭“信任此计算机来委派任何服务 (无约束)”，改用约束委派或 RBCD。',
        '将所有高权限管理员加入 Protected Users 安全组，防止其 TGT 被委派转发。',
      ],
      affectedNodeIds: unconstrainedNodes.map((n) => n.id),
      highlightEdgeIds: [],
    });
  }

  // 5. Privileged Accounts with SPN (Kerberoastable Tier-0/AdminCount)
  const privSpnUsers = snapshot.nodes.filter(
    (n) =>
      n.type === 'User' &&
      n.enabled &&
      n.properties.hasSpn === true &&
      (n.tier0 || n.properties.adminCount === true) &&
      String(n.properties.samAccountName || '').toLowerCase() !== 'krbtgt',
  );
  if (privSpnUsers.length > 0) {
    findings.push({
      id: 'finding-priv-kerberoast',
      ruleId: 'BD-005',
      title: `高权限域用户配置了 SPN，面临 Kerberoasting 风险 (${privSpnUsers.length})`,
      severity: 'high',
      category: 'kerberos',
      summary:
        '特权账户 (Tier-0 或 AdminCount=1) 注册了 ServicePrincipalName。',
      impact:
        '域内任意普通用户均可请求该特权账号的 TGS 服务票据并在离线环境下爆破密码，若口令强度不足将直接泄露域管级凭证。',
      remediation: [
        '尽快将服务运行身份与管理员个人账号彻底分离，移除管理员账号上的 SPN。',
        '业务服务账号优先迁移至 gMSA (托管服务账户)，或强制使用 25+ 位随机强密码并启用 AES-256 加密。',
      ],
      affectedNodeIds: privSpnUsers.map((n) => n.id),
      highlightEdgeIds: [],
    });
  }

  // 6. AS-REP Roastable (DONT_REQ_PREAUTH)
  const asrepUsers = snapshot.nodes.filter(
    (n) => n.type === 'User' && n.enabled && n.properties.dontReqPreauth === true,
  );
  if (asrepUsers.length > 0) {
    findings.push({
      id: 'finding-asrep',
      ruleId: 'BD-006',
      title: `域用户关闭了 Kerberos 预认证 (DONT_REQ_PREAUTH) (${asrepUsers.length})`,
      severity: 'high',
      category: 'kerberos',
      summary:
        '检测到已启用的域用户勾选了“不要求 Kerberos 预身份验证”。',
      impact:
        '无需凭证即可向 KDC 请求加密的 AS-REP 响应片段并进行离线口令破解 (AS-REP Roasting)。',
      remediation: [
        '除非有极特殊的旧版非标准客户端兼容性需求，否则立即取消勾选 DONT_REQ_PREAUTH 属性。',
        'PowerShell 参考: Set-ADAccountControl -Identity <账号> -DoesNotRequirePreAuth $false',
      ],
      affectedNodeIds: asrepUsers.map((n) => n.id),
      highlightEdgeIds: [],
    });
  }

  // 7. Constrained Delegation with Protocol Transition (S4U2Self) & RBCD
  const protocolTransNodes = snapshot.nodes.filter(
    (n) => n.enabled && n.properties.trustedToAuthForDelegation === true,
  );
  const delegationEdges = snapshot.edges.filter(
    (e) => isDelegationEdge(e.type) || e.type === 'WriteAllowedToAct',
  );
  if (protocolTransNodes.length > 0 || delegationEdges.length > 0) {
    const affected = new Set<string>([
      ...protocolTransNodes.map((n) => n.id),
      ...delegationEdges.flatMap((e) => [e.source, e.target]),
    ]);
    findings.push({
      id: 'finding-constrained-rbcd',
      ruleId: 'BD-007',
      title: `存在协议转换约束委派或 RBCD 配置 (${affected.size} 个关联对象)`,
      severity: 'high',
      category: 'delegation',
      summary:
        '发现开启了“使用任何身份验证协议”的约束委派账号，或配置了基于资源的约束委派 (RBCD) / 可写 RBCD 权限。',
      impact:
        '支持协议转换 (S4U2Self) 的约束委派或可被普通组篡改的 RBCD 配置允许主体冒充高权限用户访问目标服务器服务。',
      remediation: [
        '将约束委派限制为“仅使用 Kerberos”，关闭协议转换 (TRUSTED_TO_AUTH_FOR_DELEGATION)。',
        '逐一核查配置了 msDS-AllowedToActOnBehalfOfOtherIdentity 的服务器，并收回非运维组对计算机对象的 WriteAllowedToAct 权限。',
      ],
      affectedNodeIds: Array.from(affected),
      highlightEdgeIds: delegationEdges.map((e) => e.id),
    });
  }

  // 8. KRBTGT Password Age > 180 days
  const krbtgtNodes = snapshot.nodes.filter(
    (n) =>
      n.type === 'User' &&
      (String(n.properties.samAccountName || '').toLowerCase() === 'krbtgt' ||
        (n.sid || '').endsWith('-502')),
  );
  const oldKrbtgt = krbtgtNodes.filter((n) => {
    const age = daysSince(n.properties.pwdLastSet, refMs);
    return age !== null && age > 180;
  });
  if (oldKrbtgt.length > 0) {
    const ageDays = daysSince(oldKrbtgt[0].properties.pwdLastSet, refMs);
    findings.push({
      id: 'finding-krbtgt-age',
      ruleId: 'BD-008',
      title: `KRBTGT 核心账户密码已超过 ${ageDays} 天未轮换`,
      severity: 'high',
      category: 'kerberos',
      summary:
        'KDC 签发全网 TGT 票据所依赖的 krbtgt 账户长期未更新密钥，超过安全基线建议的 180 天周期。',
      impact:
        '若历史曾发生过凭证泄露，未轮换的 krbtgt 密钥会使长期有效的黄金票据持续存活。',
      remediation: [
        '规划维护窗口，使用微软官方 Reset-KrbTgt-Password-With-Replication-And-Validation 脚本执行轮换。',
        '注意：需间隔至少 10~24 小时（大于最大 TGT 有效期）连续重置两次，避免引发业务票据失效。',
      ],
      affectedNodeIds: oldKrbtgt.map((n) => n.id),
      highlightEdgeIds: [],
    });
  }

  // 9. Broad / Dangerous Non-Admin DACL Permissions (Shadow Credentials / WriteDacl / ForceChangePassword / etc.)
  const riskyAclEdges = snapshot.edges.filter((e) => {
    if (!isDangerousAclEdge(e.type)) return false;
    if (e.type === 'DCSync' || e.type === 'ReadLAPSPassword') return false;
    const src = engine.getNode(e.source);
    const dst = engine.getNode(e.target);
    if (!src || !dst || src.tier0) return false;
    return dst.type !== 'GPO';
  });
  if (riskyAclEdges.length > 0) {
    findings.push({
      id: 'finding-risky-acls',
      ruleId: 'BD-009',
      title: `存在过度授权的对象控制 ACL (${riskyAclEdges.length} 条高危权限边)`,
      severity: 'high',
      category: 'acl',
      summary:
        '多个普通用户或业务组对其他关键用户、安全组或计算机持有 GenericAll、WriteDacl、WriteMembers、ForceChangePassword 或 WriteKeyCredentialLink 权限。',
      impact:
        '过宽的 ACL 权限破坏了职责分离原则，容易形成横向接管或影子凭证 (Shadow Credentials) 注入通道。',
      remediation: [
        '在图谱视图中逐条核查上述 ACL 的业务合理性，删除临时调试遗留的权限条目。',
        '对 Helpdesk 等密码重置委派组，仅授权给普通员工 OU，并排除运维人员及服务账号 OU。',
      ],
      affectedNodeIds: Array.from(new Set(riskyAclEdges.flatMap((e) => [e.source, e.target]))),
      highlightEdgeIds: riskyAclEdges.map((e) => e.id),
    });
  }

  // 10. Overly Broad LAPS Password Read Access
  const broadLapsEdges = snapshot.edges.filter((e) => {
    if (e.type !== 'ReadLAPSPassword') return false;
    const src = engine.getNode(e.source);
    if (!src) return false;
    const sid = src.sid || '';
    return (
      sid === 'S-1-5-11' ||
      sid === 'S-1-1-0' ||
      sid.endsWith('-513') ||
      sid.endsWith('-515')
    );
  });
  if (broadLapsEdges.length > 0) {
    findings.push({
      id: 'finding-laps-broad',
      ruleId: 'BD-010',
      title: `LAPS 本地管理员密码读取权限过度开放 (${broadLapsEdges.length})`,
      severity: 'high',
      category: 'acl',
      summary:
        'Authenticated Users / Everyone / Domain Users 等宽泛群体被授予了读取计算机 LAPS 密码的权限。',
      impact:
        '域内任何普通员工均可直接查询目标计算机的本地管理员密码，导致终端防线失效。',
      remediation: [
        '立即从对应计算机或 OU 的 DACL 中移除宽泛群体的 LAPS 读取权限，仅授权给专职桌面运维组。',
      ],
      affectedNodeIds: Array.from(new Set(broadLapsEdges.flatMap((e) => [e.source, e.target]))),
      highlightEdgeIds: broadLapsEdges.map((e) => e.id),
    });
  }

  // 11. Insecure Domain Trusts (No SID Filtering / TGT Delegation)
  const riskyTrusts = snapshot.nodes.filter(
    (n) =>
      n.type === 'Trust' &&
      n.enabled &&
      (n.properties.sidFiltering === false || n.properties.tgtDelegation === true),
  );
  if (riskyTrusts.length > 0) {
    const trustEdges = snapshot.edges.filter(
      (e) => e.type === 'Trusts' && riskyTrusts.some((t) => t.id === e.target),
    );
    findings.push({
      id: 'finding-trust-risk',
      ruleId: 'BD-011',
      title: `域信任关系缺少 SID Filtering 或开启了 TGT 委派 (${riskyTrusts.length})`,
      severity: 'high',
      category: 'trust_gpo',
      summary:
        '检测到活跃的外部/跨林域信任未启用 SID 过滤 (Quarantine) 或允许跨组织 TGT 委派。',
      impact:
        '若信任对端域失陷，攻击者可能利用 SID History 注入或委派跨越域边界渗透至本域。',
      remediation: [
        '使用 netdom trust <本域> /domain:<对端域> /quarantine:yes 强制开启 SID Filtering。',
        '如无跨域委派业务需求，禁用 CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION 并评估启用选择性身份验证。',
      ],
      affectedNodeIds: riskyTrusts.map((n) => n.id),
      highlightEdgeIds: trustEdges.map((e) => e.id),
    });
  }

  // 12. Standard Service Accounts with SPN and Aging Passwords
  const svcSpnUsers = snapshot.nodes.filter((n) => {
    if (n.type !== 'User' || !n.enabled || !n.properties.hasSpn) return false;
    if (n.tier0 || n.properties.adminCount) return false;
    const pwdAge = daysSince(n.properties.pwdLastSet, refMs);
    return pwdAge === null || pwdAge > 180;
  });
  if (svcSpnUsers.length > 0) {
    findings.push({
      id: 'finding-svc-spn',
      ruleId: 'BD-012',
      title: `服务账号配置 SPN 且密码超 180 天未更新 (${svcSpnUsers.length})`,
      severity: 'medium',
      category: 'kerberos',
      summary:
        '多个带 SPN 的应用服务账号长期未轮换密码，存在 Kerberoasting 凭证暴露隐患。',
      impact:
        '服务账号往往在数据库、中间件或应用服务器上拥有高权限，一旦离线破解成功会引发关键业务系统失陷。',
      remediation: [
        '优先迁移至 gMSA 自动轮换密码，或在维护窗口定期更换 24 位以上高复杂度随机口令。',
        '确保服务账号支持 AES-256 加密，避免强制回退至 RC4。',
      ],
      affectedNodeIds: svcSpnUsers.map((n) => n.id),
      highlightEdgeIds: [],
    });
  }

  // 13. Weak Encryption (DES) or PASSWD_NOTREQD
  const weakAuthUsers = snapshot.nodes.filter(
    (n) =>
      n.type === 'User' &&
      n.enabled &&
      (n.properties.useDesKeyOnly === true || n.properties.passwordNotRequired === true),
  );
  if (weakAuthUsers.length > 0) {
    findings.push({
      id: 'finding-weak-auth',
      ruleId: 'BD-013',
      title: `存在启用 DES 弱加密或允许空密码 (PASSWD_NOTREQD) 的账号 (${weakAuthUsers.length})`,
      severity: 'medium',
      category: 'kerberos',
      summary:
        '部分活跃用户启用了已被淘汰的 DES 加密类型，或设置了可绕过域密码复杂度策略的 PASSWD_NOTREQD 标志。',
      impact:
        'DES 密钥极易被离线破解；PASSWD_NOTREQD 允许账号设置空密码，严重削弱身份认证防线。',
      remediation: [
        '取消勾选 USE_DES_KEY_ONLY，统一切换为 AES128/AES256 Kerberos 加密。',
        '使用 Set-ADUser -Identity <账号> -PasswordNotRequired $false 清除空密码标志并强制重置强口令。',
      ],
      affectedNodeIds: weakAuthUsers.map((n) => n.id),
      highlightEdgeIds: [],
    });
  }

  // 14. Disabled Users Still Inside Tier-0 Groups
  const disabledTier0Users = snapshot.nodes.filter(
    (n) =>
      n.type === 'User' &&
      !n.enabled &&
      n.tier0 &&
      String(n.properties.samAccountName || '').toLowerCase() !== 'krbtgt',
  );
  if (disabledTier0Users.length > 0) {
    findings.push({
      id: 'finding-disabled-tier0',
      ruleId: 'BD-014',
      title: `已禁用账号仍残留在 Tier-0 高权限组中 (${disabledTier0Users.length})`,
      severity: 'medium',
      category: 'hygiene',
      summary:
        '发现已离职或已禁用的特权账号未被移出 Domain Admins 等核心管理组。',
      impact:
        '若后续误重新启用该账号或被具有修改权限的主体重新激活，将立即恢复域管权限，同时干扰高权限审计基线。',
      remediation: [
        '离职与停用流程中必须包含“清空所有安全组成员归属”动作，并移入隔离的 Disabled Accounts OU。',
      ],
      affectedNodeIds: disabledTier0Users.map((n) => n.id),
      highlightEdgeIds: [],
    });
  }

  // 15. EOL Operating Systems & Missing LAPS Coverage
  const eolComputers = snapshot.nodes.filter(
    (n) => n.type === 'Computer' && n.enabled && isEolOs(n.properties.operatingSystem),
  );
  const nonDcComputers = snapshot.nodes.filter(
    (n) => n.type === 'Computer' && n.enabled && !n.properties.isDC,
  );
  const noLapsComputers = nonDcComputers.filter((n) => n.properties.hasLaps === false);
  if (eolComputers.length > 0) {
    findings.push({
      id: 'finding-eol-os',
      ruleId: 'BD-015',
      title: `域内存在已停止安全支持 (EOL) 的旧版操作系统 (${eolComputers.length})`,
      severity: 'medium',
      category: 'hygiene',
      summary:
        '检测到 Windows 7 / Server 2008 / Server 2012 R2 等已停止官方安全补丁支持的活跃域主机。',
      impact:
        '停止维护的系统缺乏关键安全补丁及现代 Kerberos/Credential Guard 防护，极易成为内网横向移动突破口。',
      remediation: [
        '尽快制定升级或下线计划；短期内通过网络隔离 (VLAN/防火墙) 限制其管理端口与域内横向访问。',
      ],
      affectedNodeIds: eolComputers.map((n) => n.id),
      highlightEdgeIds: [],
    });
  }

  if (noLapsComputers.length > 0) {
    findings.push({
      id: 'finding-no-laps',
      ruleId: 'BD-016',
      title: `${noLapsComputers.length}/${nonDcComputers.length} 台非域控主机未检测到 LAPS 本地密码托管`,
      severity: 'low',
      category: 'hygiene',
      summary:
        '部分成员服务器或办公终端尚未部署 Windows LAPS，本地管理员密码可能存在同密或长期不轮换风险。',
      impact:
        '若多台主机共用同一本地管理员密码，单台主机失陷会导致 Pass-the-Hash 横向扩散。',
      remediation: [
        '通过组策略全面推行 Windows LAPS，实现每台主机本地管理员密码独立随机且定期自动轮换。',
      ],
      affectedNodeIds: noLapsComputers.map((n) => n.id),
      highlightEdgeIds: [],
    });
  }

  // 16. Stale Accounts (>90 days) & Domain Baseline Policy (MAQ > 0 / No Lockout)
  const staleNodes = snapshot.nodes.filter((n) => {
    if ((n.type !== 'User' && n.type !== 'Computer') || !n.enabled) return false;
    const idle = daysSince(n.properties.lastLogon, refMs);
    return idle !== null && idle > 90;
  });
  if (staleNodes.length > 0) {
    findings.push({
      id: 'finding-stale-accounts',
      ruleId: 'BD-017',
      title: `存在超过 90 天未登录的活跃“僵尸”账号/主机 (${staleNodes.length})`,
      severity: 'low',
      category: 'hygiene',
      summary:
        '这些对象仍处于启用状态，但 lastLogonTimestamp 显示已超过 90 天无域认证活动。',
      impact:
        '长期无人关注的僵尸账号密码往往陈旧且缺乏监控，易被滥用进行隐蔽持久化。',
      remediation: [
        '建立 90 天不活跃自动禁用、180 天归档清理的生命周期治理机制。',
      ],
      affectedNodeIds: staleNodes.map((n) => n.id),
      highlightEdgeIds: [],
    });
  }

  const domainNode = snapshot.nodes.find((n) => n.type === 'Domain');
  if (
    domainNode &&
    ((domainNode.properties.machineAccountQuota ?? 0) > 0 ||
      domainNode.properties.lockoutThreshold === 0)
  ) {
    const details: string[] = [];
    if ((domainNode.properties.machineAccountQuota ?? 0) > 0) {
      details.push(`ms-DS-MachineAccountQuota = ${domainNode.properties.machineAccountQuota}（普通域用户默认可加域注册计算机）`);
    }
    if (domainNode.properties.lockoutThreshold === 0) {
      details.push('账户锁定阈值 lockoutThreshold = 0（未开启防口令爆破锁定）');
    }
    findings.push({
      id: 'finding-domain-policy',
      ruleId: 'BD-018',
      title: '域级安全策略基线偏弱 (MachineAccountQuota / 锁定阈值)',
      severity: 'low',
      category: 'hygiene',
      summary: details.join('；'),
      impact:
        '允许普通用户任意创建计算机对象会放大 RBCD 攻击面；未设置登录锁定阈值则面临密码喷洒 (Password Spraying) 风险。',
      remediation: [
        '将域对象 ms-DS-MachineAccountQuota 设为 0，仅由授权运维组统一执行计算机加域。',
        '在 Default Domain Policy 中配置合理的账户锁定策略（如 5~10 次失败锁定 15~30 分钟）并要求最小密码长度 >= 12 位。',
      ],
      affectedNodeIds: [domainNode.id],
      highlightEdgeIds: [],
    });
  }

  // Sort findings by severity then affected count
  const sevOrder: Record<RiskSeverity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
  };
  findings.sort(
    (a, b) =>
      sevOrder[a.severity] - sevOrder[b.severity] ||
      b.affectedNodeIds.length - a.affectedNodeIds.length,
  );

  // Build Node -> Findings lookup
  const nodeRiskMap = new Map<string, RiskFinding[]>();
  for (const finding of findings) {
    for (const nid of finding.affectedNodeIds) {
      const list = nodeRiskMap.get(nid) || [];
      list.push(finding);
      nodeRiskMap.set(nid, list);
    }
  }

  // Compute Posture Summary
  const countsBySeverity: Record<RiskSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  const countsByCategory: Record<RiskCategory, number> = {
    privilege_path: 0,
    acl: 0,
    kerberos: 0,
    delegation: 0,
    hygiene: 0,
    trust_gpo: 0,
  };
  for (const f of findings) {
    countsBySeverity[f.severity]++;
    countsByCategory[f.category]++;
  }

  const countsByNodeType: Record<NodeType, number> = {
    Domain: 0,
    User: 0,
    Computer: 0,
    Group: 0,
    OU: 0,
    GPO: 0,
    Trust: 0,
  };
  let enabledUsers = 0;
  let disabledUsers = 0;
  let dcCount = 0;
  let tier0Count = 0;

  for (const node of snapshot.nodes) {
    if (node.type in countsByNodeType) {
      countsByNodeType[node.type]++;
    }
    if (node.type === 'User') {
      if (node.enabled) enabledUsers++;
      else disabledUsers++;
    }
    if (node.type === 'Computer' && node.properties.isDC) {
      dcCount++;
    }
    if (node.tier0) {
      tier0Count++;
    }
  }

  const aclEdgeCount = snapshot.edges.filter((e) => isDangerousAclEdge(e.type)).length;
  const delegationEdgeCount = snapshot.edges.filter((e) => isDelegationEdge(e.type)).length;
  const exposedTier0Principals = new Set(tier0Paths.map((p) => p.sourceId)).size;

  // Smooth decaying defensive health score (0-100) so remediation progress is always visible
  const weightedRisk =
    countsBySeverity.critical * 20 +
    countsBySeverity.high * 9 +
    countsBySeverity.medium * 4 +
    countsBySeverity.low * 1.5;
  const score =
    weightedRisk === 0
      ? 100
      : Math.max(5, Math.min(99, Math.round(100 * Math.exp(-weightedRisk / 125))));
  const grade: PostureSummary['grade'] =
    score >= 88 ? 'A' : score >= 74 ? 'B' : score >= 58 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    findings,
    posture: {
      score,
      grade,
      countsBySeverity,
      countsByCategory,
      countsByNodeType,
      enabledUsers,
      disabledUsers,
      dcCount,
      tier0Count,
      exposedTier0Principals,
      aclEdgeCount,
      delegationEdgeCount,
    },
    nodeRiskMap,
    tier0Paths,
  };
}
