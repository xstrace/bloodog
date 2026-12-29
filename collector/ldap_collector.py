"""
Strictly Read-Only, AD-Safe LDAP/LDAPS Collector for BloodDog.

Safety & Stability Guarantees for Production Active Directory:
  1. 100% Read-Only: Only LDAP search operations. Zero add/modify/delete calls exist.
  2. Gentle on Domain Controllers: Paged queries (default 500/page), configurable
     inter-page sleep throttling, explicit attribute allowlists, and strict timeouts.
  3. Zero Endpoint Probing: Connects ONLY to the specified Domain Controller via LDAP(S).
     Never connects to workstations or member servers over SMB/RPC.
  4. Accurate Metadata: Uses SD_FLAGS=0x07 (Owner+Group+DACL) so regular domain users
     can read DACLs, handles Range Retrieval for >1500 member groups, resolves
     primaryGroupID implicit memberships, GPLinks, Trusts, and Delegation.
"""

from __future__ import annotations

import logging
import re
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterator

from acl_parser import (
    guid_bytes_to_str,
    parse_rbcd_allowed_principals,
    parse_security_descriptor,
    sid_bytes_to_str,
)
from ad_schema import (
    FUNCTIONAL_LEVELS,
    LDAP_SERVER_SD_FLAGS_OID,
    SCHEMA_VERSION,
    SD_FLAGS_OWNER_GROUP_DACL_BER,
    TRUST_DIRECTIONS,
    TRUST_TYPES,
    WELL_KNOWN_SIDS,
    decode_encryption_types,
    decode_trust_attributes,
    decode_uac,
    filetime_to_iso,
    is_tier0_sid,
)

logger = logging.getLogger("bloodog.collector")

_GPLINK_PATTERN = re.compile(r"\[LDAP://([^;\]]+);(\d+)\]", re.IGNORECASE)
_GPO_GUID_PATTERN = re.compile(r"cn=\{([0-9a-fA-F-]+)\}", re.IGNORECASE)
_RANGE_ATTR_PATTERN = re.compile(r"^member;range=(\d+)-(\d+|\*)$", re.IGNORECASE)


@dataclass
class CollectorConfig:
    dc_host: str
    domain: str
    username: str
    password: str
    port: int | None = None
    use_ldaps: bool = True
    use_starttls: bool = False
    insecure_tls: bool = True
    auth_method: str = "auto"  # auto | ntlm | simple
    page_size: int = 500
    throttle_seconds: float = 0.05
    connect_timeout: int = 15
    receive_timeout: int = 30
    max_objects: int = 100_000
    include_default_admin_acls: bool = False
    base_dn: str | None = None


def _first(attrs: dict[str, Any], key: str, default: Any = None) -> Any:
    """Safely extract first value from an ldap3 raw_attributes / attributes dict."""
    val = attrs.get(key)
    if val is None:
        return default
    if isinstance(val, (list, tuple)):
        return val[0] if val else default
    return val


def _as_str(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _as_str_list(attrs: dict[str, Any], key: str) -> list[str]:
    val = attrs.get(key)
    if not val:
        return []
    if not isinstance(val, (list, tuple)):
        val = [val]
    result: list[str] = []
    for item in val:
        s = _as_str(item)
        if s:
            result.append(s)
    return result


def _as_int(val: Any, default: int | None = None) -> int | None:
    if val is None:
        return default
    if isinstance(val, bytes):
        val = val.decode("utf-8", errors="replace")
    try:
        return int(val)
    except (ValueError, TypeError):
        return default


def _dn_to_domain_name(dn: str) -> str:
    parts = [p[3:] for p in dn.split(",") if p.strip().upper().startswith("DC=")]
    return ".".join(parts).upper()


def _parent_dn(dn: str) -> str | None:
    """Extract parent DN respecting escaped commas."""
    escaped = False
    for idx, ch in enumerate(dn):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == ",":
            parent = dn[idx + 1 :].strip()
            return parent if parent else None
    return None


class SafeADCollector:
    """Strictly read-only LDAP/LDAPS Active Directory metadata collector."""

    def __init__(self, config: CollectorConfig) -> None:
        self.config = config
        self.conn: Any = None
        self.base_dn: str = config.base_dn or ""
        self.domain_name: str = config.domain.upper()
        self.domain_sid: str | None = None
        self.warnings: list[str] = []

        # Indexes built during collection
        self.nodes: dict[str, dict[str, Any]] = {}
        self.dn_to_id: dict[str, str] = {}
        self.gpo_guid_to_id: dict[str, str] = {}
        self.sam_to_id: dict[str, str] = {}
        self.spn_host_to_id: dict[str, str] = {}
        self.edges: list[dict[str, Any]] = []
        self._edge_keys: set[tuple[str, str, str]] = set()
        self._raw_sd_queue: list[tuple[str, str, bytes]] = []
        self._raw_member_dns: list[tuple[str, list[str]]] = []
        self._raw_primary_groups: list[tuple[str, int]] = []
        self._raw_gplinks: list[tuple[str, str]] = []
        self._raw_constrained_delegation: list[tuple[str, list[str]]] = []
        self._raw_rbcd: list[tuple[str, bytes]] = []
        self._total_fetched: int = 0

    def _add_edge(
        self,
        source: str,
        target: str,
        edge_type: str,
        properties: dict[str, Any] | None = None,
    ) -> None:
        if not source or not target or source == target:
            return
        key = (source, target, edge_type)
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append(
            {
                "id": f"e_{len(self.edges) + 1}",
                "source": source,
                "target": target,
                "type": edge_type,
                "properties": properties or {},
            }
        )

    def _ensure_placeholder_node(self, sid: str) -> str:
        """Create a node for well-known or external SIDs referenced by ACLs/RBCD."""
        if sid in self.nodes:
            return sid
        if sid in WELL_KNOWN_SIDS:
            name, obj_type = WELL_KNOWN_SIDS[sid]
            is_external = False
        else:
            name = sid
            obj_type = "Group"
            is_external = True

        self.nodes[sid] = {
            "id": sid,
            "type": obj_type,
            "name": name,
            "distinguishedName": "",
            "sid": sid,
            "enabled": True,
            "tier0": is_tier0_sid(sid, self.domain_sid),
            "properties": {
                "wellKnown": sid in WELL_KNOWN_SIDS,
                "externalPrincipal": is_external,
            },
        }
        return sid

    def connect(self) -> None:
        """Establish a strictly read-only LDAP/LDAPS connection."""
        try:
            import ldap3
            from ldap3 import ALL, NTLM, SIMPLE, Connection, Server, Tls
        except ImportError as exc:
            raise RuntimeError(
                "未安装 ldap3 依赖。请先运行: pip install -r collector/requirements.txt"
            ) from exc

        port = self.config.port or (636 if self.config.use_ldaps else 389)
        tls_config = None
        if self.config.use_ldaps or self.config.use_starttls:
            validate = ssl.CERT_NONE if self.config.insecure_tls else ssl.CERT_REQUIRED
            tls_config = Tls(validate=validate)

        server = Server(
            self.config.dc_host,
            port=port,
            use_ssl=self.config.use_ldaps,
            tls=tls_config,
            get_info=ALL,
            connect_timeout=self.config.connect_timeout,
        )

        # Determine authentication binding style
        user = self.config.username
        auth = self.config.auth_method.lower()
        if auth == "auto":
            if "\\" in user:
                bind_auth = NTLM
                bind_user = user
            elif "@" in user or "=" in user:
                bind_auth = SIMPLE
                bind_user = user
            else:
                # Default to NTLM DOMAIN\user if short username given
                netbios = self.config.domain.split(".")[0].upper()
                bind_auth = NTLM
                bind_user = f"{netbios}\\{user}"
        elif auth == "ntlm":
            bind_auth = NTLM
            bind_user = user if "\\" in user else f"{self.config.domain.split('.')[0].upper()}\\{user}"
        else:
            bind_auth = SIMPLE
            bind_user = user if ("@" in user or "=" in user) else f"{user}@{self.config.domain}"

        logger.info(
            "正在以只读模式连接域控 %s:%d (%s)...",
            self.config.dc_host,
            port,
            "LDAPS" if self.config.use_ldaps else ("StartTLS" if self.config.use_starttls else "LDAP"),
        )

        self.conn = Connection(
            server,
            user=bind_user,
            password=self.config.password,
            authentication=bind_auth,
            read_only=True,  # Hard enforcement: ldap3 will reject any write call!
            auto_referrals=False,
            receive_timeout=self.config.receive_timeout,
        )

        if self.config.use_starttls and not self.config.use_ldaps:
            self.conn.open()
            if not self.conn.start_tls():
                raise RuntimeError(f"StartTLS 协商失败: {self.conn.last_error}")

        if not self.conn.bind():
            raise RuntimeError(
                f"LDAP 认证失败 (用户: {bind_user}): {self.conn.result.get('description')} "
                f"- {self.conn.result.get('message')}"
            )

        # Discover defaultNamingContext automatically if not specified
        if not self.base_dn:
            if server.info and server.info.other.get("defaultNamingContext"):
                self.base_dn = str(server.info.other["defaultNamingContext"][0])
            else:
                self.base_dn = ",".join(f"DC={part}" for part in self.config.domain.split("."))

        if not self.domain_name:
            self.domain_name = _dn_to_domain_name(self.base_dn)

        logger.info("连接成功 (read_only=True)，Base DN: %s", self.base_dn)

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.unbind()
            except Exception:
                pass
            self.conn = None

    def _safe_paged_search(
        self,
        search_base: str,
        search_filter: str,
        attributes: list[str],
        search_scope: str = "SUBTREE",
        with_sd_flags: bool = True,
    ) -> Iterator[tuple[str, dict[str, Any]]]:
        """
        Execute a gentle, throttled, paged read-only LDAP search.
        Yields `(dn, raw_attributes)` pairs.
        """
        import ldap3

        scope_map = {
            "BASE": ldap3.BASE,
            "LEVEL": ldap3.LEVEL,
            "SUBTREE": ldap3.SUBTREE,
        }
        controls = (
            [(LDAP_SERVER_SD_FLAGS_OID, True, SD_FLAGS_OWNER_GROUP_DACL_BER)]
            if with_sd_flags
            else None
        )

        cookie = None
        page_num = 0
        while True:
            page_num += 1
            if self._total_fetched >= self.config.max_objects:
                msg = f"达到安全上限 max_objects={self.config.max_objects}，停止后续拉取以保护域控负载。"
                if msg not in self.warnings:
                    logger.warning(msg)
                    self.warnings.append(msg)
                break

            try:
                self.conn.search(
                    search_base=search_base,
                    search_filter=search_filter,
                    search_scope=scope_map[search_scope],
                    attributes=attributes,
                    paged_size=self.config.page_size,
                    paged_cookie=cookie,
                    controls=controls,
                )
            except Exception as exc:
                msg = f"LDAP 查询异常 (filter={search_filter}, page={page_num}): {exc}"
                logger.warning(msg)
                self.warnings.append(msg)
                break

            for entry in self.conn.response:
                if entry.get("type") != "searchResEntry":
                    continue
                dn = entry.get("dn", "")
                raw_attrs = entry.get("raw_attributes") or {}
                self._total_fetched += 1
                yield dn, raw_attrs
                if self._total_fetched >= self.config.max_objects:
                    break

            # Extract paging cookie
            controls_resp = (self.conn.result or {}).get("controls") or {}
            paged_ctrl = controls_resp.get("1.2.840.113556.1.4.319")
            cookie = None
            if paged_ctrl and isinstance(paged_ctrl, dict):
                cookie = paged_ctrl.get("value", {}).get("cookie")

            if not cookie:
                break

            if self.config.throttle_seconds > 0:
                time.sleep(self.config.throttle_seconds)

    def _fetch_ranged_members(self, group_dn: str, raw_attrs: dict[str, Any]) -> list[str]:
        """Handle AD Range Retrieval for large groups (>1500 members)."""
        members = _as_str_list(raw_attrs, "member")
        range_key = None
        end_idx: str | None = None
        for key in raw_attrs.keys():
            m = _RANGE_ATTR_PATTERN.match(key)
            if m:
                range_key = key
                end_idx = m.group(2)
                members.extend(_as_str_list(raw_attrs, key))
                break

        if not range_key or end_idx == "*":
            return members

        # Fetch remaining chunks safely
        import ldap3

        next_start = int(end_idx) + 1
        while True:
            attr_req = f"member;range={next_start}-*"
            if self.config.throttle_seconds > 0:
                time.sleep(self.config.throttle_seconds)
            try:
                self.conn.search(
                    search_base=group_dn,
                    search_filter="(objectClass=*)",
                    search_scope=ldap3.BASE,
                    attributes=[attr_req],
                )
            except Exception as exc:
                self.warnings.append(f"大群组 Range 拉取失败 ({group_dn}): {exc}")
                break

            chunk_found = False
            finished = True
            for entry in self.conn.response:
                if entry.get("type") != "searchResEntry":
                    continue
                e_attrs = entry.get("raw_attributes") or {}
                for k in e_attrs.keys():
                    m = _RANGE_ATTR_PATTERN.match(k)
                    if m:
                        chunk_found = True
                        members.extend(_as_str_list(e_attrs, k))
                        if m.group(2) != "*":
                            next_start = int(m.group(2)) + 1
                            finished = False
                        break
            if not chunk_found or finished:
                break

        return members

    def collect(self) -> dict[str, Any]:
        """Run full read-only collection and return a Schema v1 snapshot dictionary."""
        started_at = time.monotonic()
        self.connect()
        try:
            self._collect_domain()
            self._collect_ous()
            self._collect_gpos()
            self._collect_groups()
            self._collect_users()
            self._collect_computers()
            self._collect_trusts()
        finally:
            self.close()

        self._resolve_relationships()
        elapsed = round(time.monotonic() - started_at, 2)

        nodes_list = list(self.nodes.values())
        logger.info(
            "采集完成！耗时 %.2fs，共采集 %d 个对象节点、%d 条关系边。",
            elapsed,
            len(nodes_list),
            len(self.edges),
        )

        return {
            "schemaVersion": SCHEMA_VERSION,
            "metadata": {
                "tool": "BloodDog",
                "collectedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "durationSeconds": elapsed,
                "domain": self.domain_name,
                "domainSid": self.domain_sid or "",
                "baseDn": self.base_dn,
                "dcHost": self.config.dc_host,
                "readOnly": True,
                "collectionMode": "ldap",
                "warnings": self.warnings,
            },
            "nodes": nodes_list,
            "edges": self.edges,
        }

    def _collect_domain(self) -> None:
        logger.info("[1/7] 采集域根对象与安全策略...")
        attrs = [
            "distinguishedName",
            "name",
            "objectSid",
            "objectGUID",
            "msDS-Behavior-Version",
            "ms-DS-MachineAccountQuota",
            "minPwdLength",
            "pwdHistoryLength",
            "lockoutThreshold",
            "maxPwdAge",
            "gPLink",
            "nTSecurityDescriptor",
        ]
        for dn, raw in self._safe_paged_search(
            self.base_dn, "(objectClass=domain)", attrs, search_scope="BASE"
        ):
            sid = sid_bytes_to_str(_first(raw, "objectSid")) or f"DOMAIN:{self.domain_name}"
            self.domain_sid = sid
            behavior = _as_int(_first(raw, "msDS-Behavior-Version"), -1)
            maq = _as_int(_first(raw, "ms-DS-MachineAccountQuota"), 10)
            min_pwd_len = _as_int(_first(raw, "minPwdLength"))
            lockout_threshold = _as_int(_first(raw, "lockoutThreshold"))
            gplink = _as_str(_first(raw, "gPLink"))

            self.nodes[sid] = {
                "id": sid,
                "type": "Domain",
                "name": self.domain_name or _dn_to_domain_name(dn),
                "distinguishedName": dn,
                "sid": sid,
                "enabled": True,
                "tier0": True,
                "properties": {
                    "functionalLevel": FUNCTIONAL_LEVELS.get(behavior, f"Unknown ({behavior})"),
                    "machineAccountQuota": maq,
                    "minPwdLength": min_pwd_len,
                    "lockoutThreshold": lockout_threshold,
                    "guid": guid_bytes_to_str(_first(raw, "objectGUID")),
                },
            }
            self.dn_to_id[dn.lower()] = sid
            if gplink:
                self._raw_gplinks.append((sid, gplink))
            sd = _first(raw, "nTSecurityDescriptor")
            if isinstance(sd, (bytes, bytearray)):
                self._raw_sd_queue.append((sid, "Domain", bytes(sd)))

    def _collect_ous(self) -> None:
        logger.info("[2/7] 采集组织单位 (OU)...")
        attrs = [
            "distinguishedName",
            "name",
            "objectGUID",
            "description",
            "gPLink",
            "gPOptions",
            "nTSecurityDescriptor",
        ]
        count = 0
        for dn, raw in self._safe_paged_search(self.base_dn, "(objectClass=organizationalUnit)", attrs):
            guid = guid_bytes_to_str(_first(raw, "objectGUID")) or dn.lower()
            node_id = f"OU:{guid}"
            name = _as_str(_first(raw, "name")) or dn.split(",")[0]
            gp_options = _as_int(_first(raw, "gPOptions"), 0)
            gplink = _as_str(_first(raw, "gPLink"))
            is_dc_ou = name.lower() == "domain controllers"

            self.nodes[node_id] = {
                "id": node_id,
                "type": "OU",
                "name": name,
                "distinguishedName": dn,
                "sid": None,
                "enabled": True,
                "tier0": is_dc_ou,
                "properties": {
                    "guid": guid,
                    "description": _as_str(_first(raw, "description")) or "",
                    "blocksInheritance": gp_options == 1,
                },
            }
            self.dn_to_id[dn.lower()] = node_id
            if gplink:
                self._raw_gplinks.append((node_id, gplink))
            sd = _first(raw, "nTSecurityDescriptor")
            if isinstance(sd, (bytes, bytearray)):
                self._raw_sd_queue.append((node_id, "OU", bytes(sd)))
            count += 1
        logger.info("    已采集 %d 个 OU", count)

    def _collect_gpos(self) -> None:
        logger.info("[3/7] 采集组策略对象 (GPO)...")
        attrs = [
            "distinguishedName",
            "name",
            "displayName",
            "objectGUID",
            "gPCFileSysPath",
            "flags",
            "nTSecurityDescriptor",
        ]
        count = 0
        for dn, raw in self._safe_paged_search(self.base_dn, "(objectClass=groupPolicyContainer)", attrs):
            raw_name = (_as_str(_first(raw, "name")) or "").strip("{}").lower()
            guid = raw_name or guid_bytes_to_str(_first(raw, "objectGUID")) or dn.lower()
            node_id = f"GPO:{guid}"
            display_name = _as_str(_first(raw, "displayName")) or raw_name or dn
            flags = _as_int(_first(raw, "flags"), 0)

            self.nodes[node_id] = {
                "id": node_id,
                "type": "GPO",
                "name": display_name,
                "distinguishedName": dn,
                "sid": None,
                "enabled": flags != 3,
                "tier0": False,
                "properties": {
                    "guid": guid,
                    "gpcPath": _as_str(_first(raw, "gPCFileSysPath")) or "",
                    "flags": flags,
                },
            }
            self.dn_to_id[dn.lower()] = node_id
            self.gpo_guid_to_id[guid.lower()] = node_id
            sd = _first(raw, "nTSecurityDescriptor")
            if isinstance(sd, (bytes, bytearray)):
                self._raw_sd_queue.append((node_id, "GPO", bytes(sd)))
            count += 1
        logger.info("    已采集 %d 个 GPO", count)

    def _collect_groups(self) -> None:
        logger.info("[4/7] 采集安全组与成员关系...")
        attrs = [
            "distinguishedName",
            "sAMAccountName",
            "name",
            "objectSid",
            "description",
            "adminCount",
            "groupType",
            "member",
            "nTSecurityDescriptor",
        ]
        count = 0
        for dn, raw in self._safe_paged_search(self.base_dn, "(objectCategory=group)", attrs):
            sid = sid_bytes_to_str(_first(raw, "objectSid")) or f"GRP:{dn.lower()}"
            sam = _as_str(_first(raw, "sAMAccountName")) or _as_str(_first(raw, "name")) or dn
            admin_count = _as_int(_first(raw, "adminCount"), 0)
            members = self._fetch_ranged_members(dn, raw)

            self.nodes[sid] = {
                "id": sid,
                "type": "Group",
                "name": f"{sam}@{self.domain_name}" if self.domain_name else sam,
                "distinguishedName": dn,
                "sid": sid,
                "enabled": True,
                "tier0": is_tier0_sid(sid, self.domain_sid),
                "properties": {
                    "samAccountName": sam,
                    "description": _as_str(_first(raw, "description")) or "",
                    "adminCount": admin_count == 1,
                    "memberCount": len(members),
                },
            }
            self.dn_to_id[dn.lower()] = sid
            self.sam_to_id[sam.lower()] = sid
            if members:
                self._raw_member_dns.append((sid, members))
            sd = _first(raw, "nTSecurityDescriptor")
            if isinstance(sd, (bytes, bytearray)):
                self._raw_sd_queue.append((sid, "Group", bytes(sd)))
            count += 1
        logger.info("    已采集 %d 个组", count)

    def _collect_users(self) -> None:
        logger.info("[5/7] 采集域用户与认证配置...")
        attrs = [
            "distinguishedName",
            "sAMAccountName",
            "userPrincipalName",
            "displayName",
            "objectSid",
            "userAccountControl",
            "primaryGroupID",
            "servicePrincipalName",
            "adminCount",
            "description",
            "pwdLastSet",
            "lastLogonTimestamp",
            "whenCreated",
            "msDS-SupportedEncryptionTypes",
            "msDS-AllowedToDelegateTo",
            "sidHistory",
            "nTSecurityDescriptor",
        ]
        search_filter = "(&(objectCategory=person)(objectClass=user))"
        count = 0
        for dn, raw in self._safe_paged_search(self.base_dn, search_filter, attrs):
            sid = sid_bytes_to_str(_first(raw, "objectSid")) or f"USR:{dn.lower()}"
            sam = _as_str(_first(raw, "sAMAccountName")) or dn
            uac = _as_int(_first(raw, "userAccountControl"), 0) or 0
            uac_flags = decode_uac(uac)
            enabled = "ACCOUNTDISABLE" not in uac_flags
            spns = _as_str_list(raw, "servicePrincipalName")
            delegation_targets = _as_str_list(raw, "msDS-AllowedToDelegateTo")
            enc_raw = _as_int(_first(raw, "msDS-SupportedEncryptionTypes"))
            admin_count = _as_int(_first(raw, "adminCount"), 0)
            primary_gid = _as_int(_first(raw, "primaryGroupID"))
            sid_history = [
                s
                for item in (raw.get("sidHistory") or [])
                if (s := sid_bytes_to_str(item))
            ]

            self.nodes[sid] = {
                "id": sid,
                "type": "User",
                "name": f"{sam}@{self.domain_name}" if self.domain_name else sam,
                "distinguishedName": dn,
                "sid": sid,
                "enabled": enabled,
                "tier0": is_tier0_sid(sid, self.domain_sid),
                "properties": {
                    "samAccountName": sam,
                    "upn": _as_str(_first(raw, "userPrincipalName")) or "",
                    "displayName": _as_str(_first(raw, "displayName")) or sam,
                    "description": _as_str(_first(raw, "description")) or "",
                    "uac": uac,
                    "uacFlags": uac_flags,
                    "adminCount": admin_count == 1,
                    "hasSpn": len(spns) > 0,
                    "spns": spns,
                    "dontReqPreauth": "DONT_REQ_PREAUTH" in uac_flags,
                    "passwordNeverExpires": "DONT_EXPIRE_PASSWORD" in uac_flags,
                    "passwordNotRequired": "PASSWD_NOTREQD" in uac_flags,
                    "unconstrainedDelegation": "TRUSTED_FOR_DELEGATION" in uac_flags,
                    "trustedToAuthForDelegation": "TRUSTED_TO_AUTH_FOR_DELEGATION" in uac_flags,
                    "allowedToDelegateTo": delegation_targets,
                    "useDesKeyOnly": "USE_DES_KEY_ONLY" in uac_flags,
                    "encryptionTypes": decode_encryption_types(enc_raw),
                    "pwdLastSet": filetime_to_iso(_first(raw, "pwdLastSet")),
                    "lastLogon": filetime_to_iso(_first(raw, "lastLogonTimestamp")),
                    "sidHistory": sid_history,
                },
            }
            self.dn_to_id[dn.lower()] = sid
            self.sam_to_id[sam.lower()] = sid
            if primary_gid is not None:
                self._raw_primary_groups.append((sid, primary_gid))
            if delegation_targets:
                self._raw_constrained_delegation.append((sid, delegation_targets))
            sd = _first(raw, "nTSecurityDescriptor")
            if isinstance(sd, (bytes, bytearray)):
                self._raw_sd_queue.append((sid, "User", bytes(sd)))
            count += 1
        logger.info("    已采集 %d 个用户", count)

    def _collect_computers(self) -> None:
        logger.info("[6/7] 采集域计算机与委派配置...")
        attrs = [
            "distinguishedName",
            "sAMAccountName",
            "dNSHostName",
            "objectSid",
            "userAccountControl",
            "primaryGroupID",
            "operatingSystem",
            "operatingSystemVersion",
            "servicePrincipalName",
            "description",
            "lastLogonTimestamp",
            "pwdLastSet",
            "msDS-AllowedToDelegateTo",
            "msDS-AllowedToActOnBehalfOfOtherIdentity",
            "ms-Mcs-AdmPwdExpirationTime",
            "msLAPS-PasswordExpirationTime",
            "nTSecurityDescriptor",
        ]
        count = 0
        for dn, raw in self._safe_paged_search(self.base_dn, "(objectCategory=computer)", attrs):
            sid = sid_bytes_to_str(_first(raw, "objectSid")) or f"CMP:{dn.lower()}"
            sam = _as_str(_first(raw, "sAMAccountName")) or dn
            dns_host = _as_str(_first(raw, "dNSHostName")) or sam.rstrip("$")
            uac = _as_int(_first(raw, "userAccountControl"), 0) or 0
            uac_flags = decode_uac(uac)
            enabled = "ACCOUNTDISABLE" not in uac_flags
            is_dc = "SERVER_TRUST_ACCOUNT" in uac_flags
            spns = _as_str_list(raw, "servicePrincipalName")
            delegation_targets = _as_str_list(raw, "msDS-AllowedToDelegateTo")
            primary_gid = _as_int(_first(raw, "primaryGroupID"))
            has_laps = bool(
                _first(raw, "ms-Mcs-AdmPwdExpirationTime")
                or _first(raw, "msLAPS-PasswordExpirationTime")
            )

            self.nodes[sid] = {
                "id": sid,
                "type": "Computer",
                "name": dns_host.upper(),
                "distinguishedName": dn,
                "sid": sid,
                "enabled": enabled,
                "tier0": is_dc or is_tier0_sid(sid, self.domain_sid),
                "properties": {
                    "samAccountName": sam,
                    "dnsHostName": dns_host,
                    "operatingSystem": _as_str(_first(raw, "operatingSystem")) or "Unknown",
                    "operatingSystemVersion": _as_str(_first(raw, "operatingSystemVersion")) or "",
                    "description": _as_str(_first(raw, "description")) or "",
                    "isDC": is_dc,
                    "hasLaps": has_laps,
                    "uac": uac,
                    "uacFlags": uac_flags,
                    "unconstrainedDelegation": "TRUSTED_FOR_DELEGATION" in uac_flags,
                    "trustedToAuthForDelegation": "TRUSTED_TO_AUTH_FOR_DELEGATION" in uac_flags,
                    "allowedToDelegateTo": delegation_targets,
                    "spns": spns,
                    "lastLogon": filetime_to_iso(_first(raw, "lastLogonTimestamp")),
                    "pwdLastSet": filetime_to_iso(_first(raw, "pwdLastSet")),
                },
            }
            self.dn_to_id[dn.lower()] = sid
            self.sam_to_id[sam.lower()] = sid
            self.spn_host_to_id[dns_host.lower()] = sid
            self.spn_host_to_id[sam.rstrip("$").lower()] = sid
            if primary_gid is not None:
                self._raw_primary_groups.append((sid, primary_gid))
            if delegation_targets:
                self._raw_constrained_delegation.append((sid, delegation_targets))
            rbcd_raw = _first(raw, "msDS-AllowedToActOnBehalfOfOtherIdentity")
            if isinstance(rbcd_raw, (bytes, bytearray)):
                self._raw_rbcd.append((sid, bytes(rbcd_raw)))
            sd = _first(raw, "nTSecurityDescriptor")
            if isinstance(sd, (bytes, bytearray)):
                self._raw_sd_queue.append((sid, "Computer", bytes(sd)))
            count += 1
        logger.info("    已采集 %d 台计算机", count)

    def _collect_trusts(self) -> None:
        logger.info("[7/7] 采集域信任关系 (Trusts)...")
        attrs = [
            "distinguishedName",
            "name",
            "trustPartner",
            "flatName",
            "securityIdentifier",
            "trustDirection",
            "trustType",
            "trustAttributes",
        ]
        count = 0
        for dn, raw in self._safe_paged_search(
            self.base_dn, "(objectClass=trustedDomain)", attrs, with_sd_flags=False
        ):
            partner = _as_str(_first(raw, "trustPartner")) or _as_str(_first(raw, "name")) or dn
            trust_sid = sid_bytes_to_str(_first(raw, "securityIdentifier"))
            node_id = f"TRUST:{partner.upper()}"
            direction_num = _as_int(_first(raw, "trustDirection"), 0) or 0
            type_num = _as_int(_first(raw, "trustType"), 2) or 2
            attrs_num = _as_int(_first(raw, "trustAttributes"), 0) or 0
            attr_flags = decode_trust_attributes(attrs_num)

            sid_filtering_enabled = (
                "QUARANTINED_DOMAIN" in attr_flags
                or "TREAT_AS_EXTERNAL" in attr_flags
                or (
                    "WITHIN_FOREST" not in attr_flags
                    and "FOREST_TRANSITIVE" in attr_flags
                    and "CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION" not in attr_flags
                )
            )

            self.nodes[node_id] = {
                "id": node_id,
                "type": "Trust",
                "name": partner.upper(),
                "distinguishedName": dn,
                "sid": trust_sid,
                "enabled": direction_num != 0,
                "tier0": False,
                "properties": {
                    "flatName": _as_str(_first(raw, "flatName")) or "",
                    "direction": TRUST_DIRECTIONS.get(direction_num, "Unknown"),
                    "trustType": TRUST_TYPES.get(type_num, "Unknown"),
                    "trustAttributes": attr_flags,
                    "sidFiltering": sid_filtering_enabled,
                    "tgtDelegation": "CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION" in attr_flags,
                },
            }
            if self.domain_sid:
                self._add_edge(
                    self.domain_sid,
                    node_id,
                    "Trusts",
                    {
                        "direction": TRUST_DIRECTIONS.get(direction_num, "Unknown"),
                        "sidFiltering": sid_filtering_enabled,
                    },
                )
            count += 1
        logger.info("    已采集 %d 条域信任关系", count)

    def _resolve_relationships(self) -> None:
        """Resolve DN links, primary groups, OU containment, GPLinks, delegations, and DACLs."""
        # 1. Explicit Group Memberships
        for group_id, member_dns in self._raw_member_dns:
            for m_dn in member_dns:
                member_id = self.dn_to_id.get(m_dn.lower())
                if member_id:
                    self._add_edge(member_id, group_id, "MemberOf")

        # 2. Implicit primaryGroupID memberships
        if self.domain_sid:
            for principal_id, primary_gid in self._raw_primary_groups:
                group_sid = f"{self.domain_sid}-{primary_gid}"
                if group_sid in self.nodes:
                    self._add_edge(principal_id, group_sid, "MemberOf", {"primaryGroup": True})

        # 3. OU / Domain Containment (Contains)
        for node_id, node in list(self.nodes.items()):
            dn = node.get("distinguishedName")
            if not dn or node["type"] in ("Domain", "GPO", "Trust"):
                continue
            parent = _parent_dn(dn)
            # Walk up to nearest known OU or Domain
            while parent:
                parent_id = self.dn_to_id.get(parent.lower())
                if parent_id and self.nodes[parent_id]["type"] in ("Domain", "OU"):
                    self._add_edge(parent_id, node_id, "Contains")
                    break
                parent = _parent_dn(parent)

        # 4. GPO Links (gPLink)
        for container_id, gplink_str in self._raw_gplinks:
            container_tier0 = self.nodes.get(container_id, {}).get("tier0", False)
            for match in _GPLINK_PATTERN.finditer(gplink_str):
                link_dn, opt_str = match.group(1), match.group(2)
                opt = int(opt_str)
                # Bit 0 (1) = Link Disabled; Bit 1 (2) = Enforced
                if opt & 1:
                    continue
                enforced = bool(opt & 2)
                gpo_id = self.dn_to_id.get(link_dn.lower())
                if not gpo_id:
                    gm = _GPO_GUID_PATTERN.search(link_dn)
                    if gm:
                        gpo_id = self.gpo_guid_to_id.get(gm.group(1).lower())
                if gpo_id:
                    self._add_edge(gpo_id, container_id, "GPLink", {"enforced": enforced})
                    if container_tier0 and gpo_id in self.nodes:
                        self.nodes[gpo_id]["tier0"] = True

        # 5. Constrained Delegation (msDS-AllowedToDelegateTo)
        for principal_id, spns in self._raw_constrained_delegation:
            for spn in spns:
                # SPN format: service/host[:port][/service_name]
                parts = spn.split("/")
                if len(parts) < 2:
                    continue
                host = parts[1].split(":")[0].lower()
                short_host = host.split(".")[0]
                target_id = self.spn_host_to_id.get(host) or self.spn_host_to_id.get(short_host)
                if target_id:
                    self._add_edge(principal_id, target_id, "AllowedToDelegate", {"spn": spn})

        # 6. Resource-Based Constrained Delegation (RBCD)
        for target_computer_id, rbcd_bytes in self._raw_rbcd:
            for allowed_sid in parse_rbcd_allowed_principals(rbcd_bytes):
                src_id = self._ensure_placeholder_node(allowed_sid)
                self._add_edge(src_id, target_computer_id, "AllowedToAct")

        # 7. Binary Security Descriptor (DACL / Owner) edges
        logger.info("正在解析 %d 个对象的安全描述符 (DACL)...", len(self._raw_sd_queue))
        for target_id, target_type, sd_bytes in self._raw_sd_queue:
            parsed = parse_security_descriptor(
                sd_bytes,
                target_type=target_type,
                domain_sid=self.domain_sid,
                include_default_admins=self.config.include_default_admin_acls,
            )
            if target_id in self.nodes:
                self.nodes[target_id]["properties"]["daclProtected"] = parsed.dacl_protected
            for ace in parsed.aces:
                src_id = self._ensure_placeholder_node(ace.principal_sid)
                self._add_edge(
                    src_id,
                    target_id,
                    ace.right,
                    {
                        "isAcl": True,
                        "inherited": ace.is_inherited,
                        **({"guid": ace.object_type_guid} if ace.object_type_guid else {}),
                    },
                )
