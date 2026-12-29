"""
Realistic Enterprise AD Snapshot Generator for BloodDog.
Generates a complete Schema v1 snapshot with realistic OUs, GPOs, Users, Groups,
Computers, Trusts, ACL paths, Delegation risks, and Kerberos hygiene findings
for offline testing and UI demonstration.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from ad_schema import SCHEMA_VERSION


def _iso_days_ago(days: int) -> str:
    dt = datetime.now(timezone.utc) - timedelta(days=days)
    return dt.isoformat().replace("+00:00", "Z")


def generate_mock_snapshot(domain: str = "CORP.LOCAL") -> dict[str, Any]:
    dom = domain.upper()
    dc_dn = ",".join(f"DC={part}" for part in dom.split("."))
    domain_sid = "S-1-5-21-3849201145-2190448120-904118732"

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    def add_node(node: dict[str, Any]) -> str:
        nodes.append(node)
        return node["id"]

    def add_edge(source: str, target: str, edge_type: str, props: dict[str, Any] | None = None) -> None:
        edges.append(
            {
                "id": f"e_{len(edges) + 1}",
                "source": source,
                "target": target,
                "type": edge_type,
                "properties": props or {},
            }
        )

    # 1. Domain
    dom_id = add_node(
        {
            "id": domain_sid,
            "type": "Domain",
            "name": dom,
            "distinguishedName": dc_dn,
            "sid": domain_sid,
            "enabled": True,
            "tier0": True,
            "properties": {
                "functionalLevel": "Windows Server 2016",
                "machineAccountQuota": 10,
                "minPwdLength": 8,
                "lockoutThreshold": 0,
                "daclProtected": False,
            },
        }
    )

    # 2. OUs
    ou_dc = add_node(
        {
            "id": "OU:11111111-1111-1111-1111-000000000001",
            "type": "OU",
            "name": "Domain Controllers",
            "distinguishedName": f"OU=Domain Controllers,{dc_dn}",
            "sid": None,
            "enabled": True,
            "tier0": True,
            "properties": {"description": "核心域控制器组织单位", "blocksInheritance": False},
        }
    )
    ou_servers = add_node(
        {
            "id": "OU:11111111-1111-1111-1111-000000000002",
            "type": "OU",
            "name": "Production Servers",
            "distinguishedName": f"OU=Production Servers,{dc_dn}",
            "sid": None,
            "enabled": True,
            "tier0": False,
            "properties": {"description": "业务应用与数据库服务器", "blocksInheritance": False},
        }
    )
    ou_it = add_node(
        {
            "id": "OU:11111111-1111-1111-1111-000000000003",
            "type": "OU",
            "name": "IT & Operations",
            "distinguishedName": f"OU=IT & Operations,{dc_dn}",
            "sid": None,
            "enabled": True,
            "tier0": False,
            "properties": {"description": "运维与服务台部门", "blocksInheritance": False},
        }
    )
    ou_corp = add_node(
        {
            "id": "OU:11111111-1111-1111-1111-000000000004",
            "type": "OU",
            "name": "Corporate Users",
            "distinguishedName": f"OU=Corporate Users,{dc_dn}",
            "sid": None,
            "enabled": True,
            "tier0": False,
            "properties": {"description": "企业研发与职能部门员工", "blocksInheritance": False},
        }
    )
    ou_svc = add_node(
        {
            "id": "OU:11111111-1111-1111-1111-000000000005",
            "type": "OU",
            "name": "Service Accounts",
            "distinguishedName": f"OU=Service Accounts,{dc_dn}",
            "sid": None,
            "enabled": True,
            "tier0": False,
            "properties": {"description": "中间件与自动化服务账号", "blocksInheritance": False},
        }
    )
    ou_wkstn = add_node(
        {
            "id": "OU:11111111-1111-1111-1111-000000000006",
            "type": "OU",
            "name": "Workstations",
            "distinguishedName": f"OU=Workstations,{dc_dn}",
            "sid": None,
            "enabled": True,
            "tier0": False,
            "properties": {"description": "员工办公终端", "blocksInheritance": False},
        }
    )
    for ou in (ou_dc, ou_servers, ou_it, ou_corp, ou_svc, ou_wkstn):
        add_edge(dom_id, ou, "Contains")

    # 3. GPOs
    gpo_default = add_node(
        {
            "id": "GPO:31b2f340-016d-11d2-945f-00c04fb984f9",
            "type": "GPO",
            "name": "Default Domain Policy",
            "distinguishedName": f"CN={{31B2F340-016D-11D2-945F-00C04FB984F9}},CN=Policies,CN=System,{dc_dn}",
            "sid": None,
            "enabled": True,
            "tier0": True,
            "properties": {"gpcPath": f"\\\\{dom}\\sysvol\\{dom}\\Policies\\{{31B2F340-016D-11D2-945F-00C04FB984F9}}"},
        }
    )
    gpo_dc = add_node(
        {
            "id": "GPO:6ac1786c-016f-11d2-945f-00c04fb984f9",
            "type": "GPO",
            "name": "Default Domain Controllers Policy",
            "distinguishedName": f"CN={{6AC1786C-016F-11D2-945F-00C04FB984F9}},CN=Policies,CN=System,{dc_dn}",
            "sid": None,
            "enabled": True,
            "tier0": True,
            "properties": {"gpcPath": f"\\\\{dom}\\sysvol\\{dom}\\Policies\\{{6AC1786C-016F-11D2-945F-00C04FB984F9}}"},
        }
    )
    gpo_servers = add_node(
        {
            "id": "GPO:a91c8201-48f3-4d21-b990-18273645aaaa",
            "type": "GPO",
            "name": "Server Baseline & Audit Policy",
            "distinguishedName": f"CN={{A91C8201-48F3-4D21-B990-18273645AAAA}},CN=Policies,CN=System,{dc_dn}",
            "sid": None,
            "enabled": True,
            "tier0": False,
            "properties": {"gpcPath": f"\\\\{dom}\\sysvol\\{dom}\\Policies\\{{A91C8201-48F3-4D21-B990-18273645AAAA}}"},
        }
    )
    add_edge(gpo_default, dom_id, "GPLink", {"enforced": True})
    add_edge(gpo_dc, ou_dc, "GPLink", {"enforced": True})
    add_edge(gpo_servers, ou_servers, "GPLink", {"enforced": False})

    # 4. Groups
    def mk_group(rid: str, sam: str, desc: str, tier0: bool = False, admin_count: bool = False, ou: str | None = None, full_sid: str | None = None) -> str:
        sid = full_sid or f"{domain_sid}-{rid}"
        gid = add_node(
            {
                "id": sid,
                "type": "Group",
                "name": f"{sam}@{dom}" if not full_sid else sam,
                "distinguishedName": f"CN={sam},{ou or f'CN=Users,{dc_dn}'}",
                "sid": sid,
                "enabled": True,
                "tier0": tier0,
                "properties": {
                    "samAccountName": sam,
                    "description": desc,
                    "adminCount": admin_count,
                },
            }
        )
        return gid

    g_da = mk_group("512", "Domain Admins", "域管理员组 (Tier-0)", tier0=True, admin_count=True)
    g_ea = mk_group("519", "Enterprise Admins", "企业管理员组 (Tier-0)", tier0=True, admin_count=True)
    g_dc = mk_group("516", "Domain Controllers", "域控制器组 (Tier-0)", tier0=True, admin_count=True)
    g_du = mk_group("513", "Domain Users", "所有域用户默认主组", tier0=False)
    g_dcomp = mk_group("515", "Domain Computers", "所有域计算机默认主组", tier0=False)
    g_backup = mk_group("551", "BUILTIN\\Backup Operators", "内置备份操作员 (Tier-0)", tier0=True, admin_count=True, full_sid="S-1-5-32-551")
    g_acct_ops = mk_group("548", "BUILTIN\\Account Operators", "内置账号操作员 (Tier-0)", tier0=True, admin_count=True, full_sid="S-1-5-32-548")
    g_auth_users = mk_group("11", "Authenticated Users", "所有已认证身份", tier0=False, full_sid="S-1-5-11")

    g_it_admins = mk_group("1101", "IT-Tier1-Admins", "核心基础设施运维团队", tier0=False, admin_count=True)
    g_helpdesk = mk_group("1102", "Helpdesk-L2", "二线桌面与账号支持组", tier0=False)
    g_devops = mk_group("1103", "DevOps-Engineers", "CI/CD 与云平台研发运维组", tier0=False)
    g_sql_admins = mk_group("1104", "DBA-Admins", "数据库管理员组", tier0=False)
    g_gpo_editors = mk_group("1105", "GPO-Maintenance", "历史遗留 GPO 维护委托组", tier0=False)
    g_rd_team = mk_group("1106", "RD-Engineering", "核心研发部门", tier0=False)
    g_finance = mk_group("1107", "Finance-Dept", "财务部门", tier0=False)
    g_contractors = mk_group("1108", "External-Contractors", "外包与临时顾问组", tier0=False)

    add_edge(ou_it, g_it_admins, "Contains")
    add_edge(ou_it, g_helpdesk, "Contains")
    add_edge(ou_it, g_gpo_editors, "Contains")
    add_edge(ou_corp, g_devops, "Contains")
    add_edge(ou_corp, g_rd_team, "Contains")
    add_edge(ou_corp, g_finance, "Contains")
    add_edge(ou_corp, g_contractors, "Contains")

    # 5. Users
    def mk_user(
        rid: str,
        sam: str,
        display: str,
        ou_id: str,
        *,
        enabled: bool = True,
        tier0: bool = False,
        admin_count: bool = False,
        spns: list[str] | None = None,
        dont_req_preauth: bool = False,
        pwd_never_expires: bool = False,
        pwd_not_req: bool = False,
        unconstrained: bool = False,
        constrained_targets: list[str] | None = None,
        t2a4d: bool = False,
        des_only: bool = False,
        pwd_days: int = 35,
        logon_days: int | None = 3,
        desc: str = "",
    ) -> str:
        sid = f"{domain_sid}-{rid}"
        flags = ["NORMAL_ACCOUNT"]
        if not enabled:
            flags.append("ACCOUNTDISABLE")
        if dont_req_preauth:
            flags.append("DONT_REQ_PREAUTH")
        if pwd_never_expires:
            flags.append("DONT_EXPIRE_PASSWORD")
        if pwd_not_req:
            flags.append("PASSWD_NOTREQD")
        if unconstrained:
            flags.append("TRUSTED_FOR_DELEGATION")
        if t2a4d:
            flags.append("TRUSTED_TO_AUTH_FOR_DELEGATION")
        if des_only:
            flags.append("USE_DES_KEY_ONLY")

        uid = add_node(
            {
                "id": sid,
                "type": "User",
                "name": f"{sam}@{dom}",
                "distinguishedName": f"CN={display},OU=Users,{dc_dn}",
                "sid": sid,
                "enabled": enabled,
                "tier0": tier0,
                "properties": {
                    "samAccountName": sam,
                    "upn": f"{sam}@{dom.lower()}",
                    "displayName": display,
                    "description": desc,
                    "uacFlags": flags,
                    "adminCount": admin_count,
                    "hasSpn": bool(spns),
                    "spns": spns or [],
                    "dontReqPreauth": dont_req_preauth,
                    "passwordNeverExpires": pwd_never_expires,
                    "passwordNotRequired": pwd_not_req,
                    "unconstrainedDelegation": unconstrained,
                    "trustedToAuthForDelegation": t2a4d,
                    "allowedToDelegateTo": constrained_targets or [],
                    "useDesKeyOnly": des_only,
                    "encryptionTypes": ["DES-CBC-MD5", "RC4-HMAC"] if des_only else ["AES128-CTS-HMAC-SHA1-96", "AES256-CTS-HMAC-SHA1-96"],
                    "pwdLastSet": _iso_days_ago(pwd_days),
                    "lastLogon": _iso_days_ago(logon_days) if logon_days is not None else None,
                    "sidHistory": [],
                },
            }
        )
        add_edge(ou_id, uid, "Contains")
        add_edge(uid, g_du, "MemberOf", {"primaryGroup": True})
        return uid

    u_admin = mk_user("500", "Administrator", "Built-in Administrator", ou_it, tier0=True, admin_count=True, pwd_never_expires=True, pwd_days=410, logon_days=1, desc="域内置超级管理员")
    u_krbtgt = mk_user("502", "krbtgt", "Kerberos TGT Account", ou_it, enabled=False, tier0=True, admin_count=True, pwd_days=685, logon_days=None, desc="KDC 服务核心账户，超过 600 天未轮换")
    u_da_zhang = mk_user("1201", "adm_zhangwei", "张伟 (Domain Admin)", ou_it, tier0=True, admin_count=True, pwd_days=28, logon_days=1, desc="专职域管账号")
    u_da_li = mk_user("1202", "adm_lina", "李娜 (Domain Admin)", ou_it, tier0=True, admin_count=True, spns=["MSSQLSvc/sql-core.corp.local:1433"], pwd_never_expires=True, pwd_days=290, logon_days=2, desc="历史原因配置了 SPN 的域管账号")
    u_da_old = mk_user("1203", "adm_former_cto", "前任运维负责人 (已离职)", ou_it, enabled=False, tier0=True, admin_count=True, pwd_days=520, logon_days=310, desc="已禁用但未移出 Domain Admins")

    u_it_wang = mk_user("1210", "wangqiang", "王强 (高级运维)", ou_it, admin_count=True, pwd_days=60, logon_days=1, desc="基础设施运维工程师")
    u_it_chen = mk_user("1211", "chenhao", "陈浩 (二线支持)", ou_it, pwd_days=45, logon_days=2, desc="Helpdesk 密码重置专员")
    u_devops_liu = mk_user("1212", "liuyang", "刘洋 (DevOps)", ou_corp, pwd_days=25, logon_days=1, desc="CI/CD 发布平台维护")
    u_dev_zhao = mk_user("1213", "zhaomin", "赵敏 (后端研发)", ou_corp, pwd_days=50, logon_days=4, desc="业务系统后端工程师")
    u_fin_sun = mk_user("1214", "sunli", "孙丽 (财务专员)", ou_corp, pwd_days=80, logon_days=2, desc="财务结算组")
    u_contractor = mk_user("1215", "ext_vendor01", "外包驻场测试账号", ou_corp, dont_req_preauth=True, pwd_not_req=True, pwd_days=260, logon_days=18, desc="外包联调临时账户，关闭了 Kerberos 预认证")
    u_stale_1 = mk_user("1216", "zhoujie", "周杰 (长期未登录)", ou_corp, pwd_never_expires=True, pwd_days=480, logon_days=215, desc="调岗后未回收的活跃域账号")
    u_stale_2 = mk_user("1217", "legacy_erp_user", "旧版 ERP 同步账号", ou_svc, des_only=True, pwd_never_expires=True, pwd_days=720, logon_days=145, desc="老系统集成账号，启用了 DES 弱加密")

    u_svc_backup = mk_user("1301", "svc_backup", "企业备份服务账号", ou_svc, spns=["BackupSvc/bk01.corp.local"], pwd_never_expires=True, pwd_days=430, logon_days=1, desc="全网备份系统服务账户")
    u_svc_sql = mk_user("1302", "svc_mssql_prod", "生产 SQL Server 服务", ou_svc, spns=["MSSQLSvc/db01.corp.local:1433", "MSSQLSvc/db02.corp.local:1433"], pwd_never_expires=True, pwd_days=340, logon_days=1, desc="核心账务数据库服务账户")
    u_svc_ci = mk_user("1303", "svc_jenkins_cd", "Jenkins 自动化部署账号", ou_svc, constrained_targets=["cifs/app01.corp.local", "http/app01.corp.local"], t2a4d=True, pwd_never_expires=True, pwd_days=210, logon_days=1, desc="开启协议转换约束委派的发布账号")
    u_svc_sync = mk_user("1304", "svc_dirsync_legacy", "目录同步遗留账号", ou_svc, pwd_never_expires=True, pwd_days=510, logon_days=5, desc="历史遗留目录同步账户，仍保留域复制权限")
    u_svc_web = mk_user("1305", "svc_portal_iis", "内网门户 IIS 池账号", ou_svc, dont_req_preauth=True, spns=["HTTP/portal.corp.local"], pwd_days=190, logon_days=1, desc="内网门户应用池账户")

    # 6. Computers
    def mk_comp(
        rid: str,
        host: str,
        os_name: str,
        ou_id: str,
        *,
        is_dc: bool = False,
        enabled: bool = True,
        has_laps: bool = True,
        unconstrained: bool = False,
        constrained_targets: list[str] | None = None,
        t2a4d: bool = False,
        logon_days: int = 1,
        desc: str = "",
    ) -> str:
        sid = f"{domain_sid}-{rid}"
        flags = ["SERVER_TRUST_ACCOUNT"] if is_dc else ["WORKSTATION_TRUST_ACCOUNT"]
        if not enabled:
            flags.append("ACCOUNTDISABLE")
        if unconstrained:
            flags.append("TRUSTED_FOR_DELEGATION")
        if t2a4d:
            flags.append("TRUSTED_TO_AUTH_FOR_DELEGATION")

        cid = add_node(
            {
                "id": sid,
                "type": "Computer",
                "name": f"{host}.{dom}".upper(),
                "distinguishedName": f"CN={host},OU=Computers,{dc_dn}",
                "sid": sid,
                "enabled": enabled,
                "tier0": is_dc,
                "properties": {
                    "samAccountName": f"{host}$",
                    "dnsHostName": f"{host}.{dom.lower()}",
                    "operatingSystem": os_name,
                    "description": desc,
                    "isDC": is_dc,
                    "hasLaps": has_laps,
                    "uacFlags": flags,
                    "unconstrainedDelegation": unconstrained,
                    "trustedToAuthForDelegation": t2a4d,
                    "allowedToDelegateTo": constrained_targets or [],
                    "lastLogon": _iso_days_ago(logon_days),
                },
            }
        )
        add_edge(ou_id, cid, "Contains")
        add_edge(cid, g_dc if is_dc else g_dcomp, "MemberOf", {"primaryGroup": True})
        return cid

    c_dc01 = mk_comp("1001", "DC01", "Windows Server 2019 Datacenter", ou_dc, is_dc=True, unconstrained=True, desc="主域控制器 PDC Emulator")
    c_dc02 = mk_comp("1002", "DC02", "Windows Server 2019 Datacenter", ou_dc, is_dc=True, unconstrained=True, desc="辅助域控制器")
    c_app01 = mk_comp("1401", "APP01", "Windows Server 2016 Standard", ou_servers, has_laps=False, unconstrained=True, desc="旧版 OA 应用服务器（错误开启了无约束委派）")
    c_db01 = mk_comp("1402", "DB01", "Windows Server 2019 Standard", ou_servers, has_laps=True, desc="核心 SQL Server 集群主节点")
    c_bk01 = mk_comp("1403", "BK01", "Windows Server 2012 R2 Standard", ou_servers, has_laps=False, desc="已停止官方支持的备份服务器")
    c_ci01 = mk_comp("1404", "CI-RUNNER01", "Windows Server 2022 Standard", ou_servers, has_laps=True, desc="自动化构建节点")
    c_file01 = mk_comp("1405", "FILESRV01", "Windows Server 2016 Standard", ou_servers, has_laps=False, desc="企业文件共享服务器")
    c_ws01 = mk_comp("1501", "WS-FINANCE-01", "Windows 11 Enterprise", ou_wkstn, has_laps=True, logon_days=1, desc="财务部终端")
    c_ws02 = mk_comp("1502", "WS-DEV-042", "Windows 10 Enterprise", ou_wkstn, has_laps=False, logon_days=2, desc="研发部开发机")
    c_ws_old = mk_comp("1503", "WS-LEGACY-09", "Windows 7 Professional", ou_wkstn, has_laps=False, logon_days=185, desc="超期未下线的旧终端 (Windows 7)")

    # 7. Trusts
    t_partner = add_node(
        {
            "id": "TRUST:SUBSIDIARY.LOCAL",
            "type": "Trust",
            "name": "SUBSIDIARY.LOCAL",
            "distinguishedName": f"CN=subsidiary.local,CN=System,{dc_dn}",
            "sid": "S-1-5-21-1002003004-556677889-112233445",
            "enabled": True,
            "tier0": False,
            "properties": {
                "flatName": "SUBSIDIARY",
                "direction": "Bidirectional",
                "trustType": "Uplevel (Active Directory)",
                "trustAttributes": ["FOREST_TRANSITIVE", "CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION"],
                "sidFiltering": False,
                "tgtDelegation": True,
            },
        }
    )
    add_edge(dom_id, t_partner, "Trusts", {"direction": "Bidirectional", "sidFiltering": False})

    # 8. Group Memberships (including realistic nested chains)
    for u in (u_admin, u_da_zhang, u_da_li, u_da_old):
        add_edge(u, g_da, "MemberOf")
    add_edge(u_admin, g_ea, "MemberOf")
    add_edge(u_svc_backup, g_backup, "MemberOf")
    add_edge(u_it_wang, g_it_admins, "MemberOf")
    add_edge(u_it_chen, g_helpdesk, "MemberOf")
    add_edge(u_devops_liu, g_devops, "MemberOf")
    add_edge(u_dev_zhao, g_rd_team, "MemberOf")
    add_edge(u_fin_sun, g_finance, "MemberOf")
    add_edge(u_contractor, g_contractors, "MemberOf")
    add_edge(u_svc_sql, g_sql_admins, "MemberOf")
    add_edge(u_it_wang, g_gpo_editors, "MemberOf")
    add_edge(g_devops, g_gpo_editors, "MemberOf")

    # 9. Realistic Misconfigured ACLs & Attack/Escalation Paths to Tier-0
    # Path 1 (Critical): svc_dirsync_legacy has forgotten DCSync right directly on Domain root
    add_edge(u_svc_sync, dom_id, "DCSync", {"isAcl": True, "inherited": False})

    # Path 2 (Critical): DevOps-Engineers -> GPO-Maintenance -> GenericWrite on Default Domain Controllers Policy -> DC OU -> DC01
    add_edge(g_gpo_editors, gpo_dc, "GenericWrite", {"isAcl": True, "inherited": False})

    # Path 3 (Critical): Helpdesk-L2 -> ForceChangePassword -> wangqiang -> IT-Tier1-Admins -> WriteMembers -> Account Operators (Tier-0)
    add_edge(g_helpdesk, u_it_wang, "ForceChangePassword", {"isAcl": True, "inherited": False})
    add_edge(g_it_admins, g_acct_ops, "WriteMembers", {"isAcl": True, "inherited": False})

    # Path 4 (Critical): svc_jenkins_cd -> WriteDacl -> IT-Tier1-Admins
    add_edge(u_svc_ci, g_it_admins, "WriteDacl", {"isAcl": True, "inherited": False})

    # Path 5 (High): liuyang -> GenericAll -> svc_backup (which is member of Backup Operators Tier-0)
    add_edge(u_devops_liu, u_svc_backup, "GenericAll", {"isAcl": True, "inherited": False})

    # Path 6 (High): RD-Engineering -> WriteOwner -> Server Baseline GPO
    add_edge(g_rd_team, gpo_servers, "WriteOwner", {"isAcl": True, "inherited": False})

    # Path 7 (High): Constrained Delegation & RBCD edges
    add_edge(u_svc_ci, c_app01, "AllowedToDelegate", {"spn": "cifs/app01.corp.local"})
    add_edge(c_ci01, c_db01, "AllowedToAct", {"rbcd": True})
    add_edge(g_devops, c_ci01, "WriteAllowedToAct", {"isAcl": True, "inherited": False})

    # Path 8 (High): Authenticated Users -> ReadLAPSPassword on WS-FINANCE-01 (overly broad LAPS delegation)
    add_edge(g_auth_users, c_ws01, "ReadLAPSPassword", {"isAcl": True, "inherited": True})

    # Path 9 (High): zhaomin -> WriteKeyCredentialLink -> svc_sql
    add_edge(u_dev_zhao, u_svc_sql, "WriteKeyCredentialLink", {"isAcl": True, "inherited": False})

    # Extra normal organizational reference edges for richer graph
    add_edge(g_sql_admins, c_db01, "GenericWrite", {"isAcl": True, "inherited": False})
    add_edge(g_helpdesk, c_ws02, "ReadLAPSPassword", {"isAcl": True, "inherited": False})

    return {
        "schemaVersion": SCHEMA_VERSION,
        "metadata": {
            "tool": "BloodDog",
            "collectedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "durationSeconds": 1.42,
            "domain": dom,
            "domainSid": domain_sid,
            "baseDn": dc_dn,
            "dcHost": f"dc01.{dom.lower()}",
            "readOnly": True,
            "collectionMode": "mock",
            "warnings": [],
        },
        "nodes": nodes,
        "edges": edges,
    }
