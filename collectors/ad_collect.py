#!/usr/bin/env python3
"""
BloodDog — AD 域身份资产单文件只读采集器 (Standalone Single-File Collector)

特点：
  - 单文件直接拷贝即可运行，无需其他同目录模块文件（仅需 pip install ldap3）
  - 支持「交互向导模式」：直接运行 `python3 ad_collect.py` 按提示输入即可，非技术人员也能上手
  - 严格只读 (ldap3 read_only=True)，自动分页 + 限流 + SD_FLAGS=0x07，不扫描内网终端，保护生产域控
"""

from __future__ import annotations

import argparse
import getpass
import gzip
import json
import logging
import re
import ssl
import struct
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator


# === Section 1: AD Schema & Helpers ===
"""
BloodDog AD Snapshot Schema v1 constants, well-known SIDs, UAC flags, and AD GUIDs.
Pure Python standard library only.
"""


from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.0"

# LDAP_SERVER_SD_FLAGS_OID: request OWNER (0x1) | GROUP (0x2) | DACL (0x4) = 0x7
# Excludes SACL (0x8) so standard non-admin domain users can read nTSecurityDescriptor.
LDAP_SERVER_SD_FLAGS_OID = "1.2.840.113556.1.4.801"
SD_FLAGS_OWNER_GROUP_DACL_BER = b"\x30\x03\x02\x01\x07"

# Windows FILETIME epoch: 1601-01-01T00:00:00Z
_FILETIME_EPOCH_DIFF_SECONDS = 11644473600

# UserAccountControl bitmask flags
UAC_FLAGS: dict[int, str] = {
    0x00000002: "ACCOUNTDISABLE",
    0x00000010: "LOCKOUT",
    0x00000020: "PASSWD_NOTREQD",
    0x00000040: "PASSWD_CANT_CHANGE",
    0x00000080: "ENCRYPTED_TEXT_PWD_ALLOWED",
    0x00000200: "NORMAL_ACCOUNT",
    0x00000800: "INTERDOMAIN_TRUST_ACCOUNT",
    0x00001000: "WORKSTATION_TRUST_ACCOUNT",
    0x00002000: "SERVER_TRUST_ACCOUNT",
    0x00010000: "DONT_EXPIRE_PASSWORD",
    0x00040000: "SMARTCARD_REQUIRED",
    0x00080000: "TRUSTED_FOR_DELEGATION",
    0x00100000: "NOT_DELEGATED",
    0x00200000: "USE_DES_KEY_ONLY",
    0x00400000: "DONT_REQ_PREAUTH",
    0x00800000: "PASSWORD_EXPIRED",
    0x01000000: "TRUSTED_TO_AUTH_FOR_DELEGATION",
    0x04000000: "PARTIAL_SECRETS_ACCOUNT",
}

# msDS-SupportedEncryptionTypes bitmask
ENCRYPTION_TYPES: dict[int, str] = {
    0x01: "DES-CBC-CRC",
    0x02: "DES-CBC-MD5",
    0x04: "RC4-HMAC",
    0x08: "AES128-CTS-HMAC-SHA1-96",
    0x10: "AES256-CTS-HMAC-SHA1-96",
}

# AD Domain Functional Levels (msDS-Behavior-Version)
FUNCTIONAL_LEVELS: dict[int, str] = {
    0: "Windows 2000",
    1: "Windows Server 2003 Interim",
    2: "Windows Server 2003",
    3: "Windows Server 2008",
    4: "Windows Server 2008 R2",
    5: "Windows Server 2012",
    6: "Windows Server 2012 R2",
    7: "Windows Server 2016",
    10: "Windows Server 2025",
}

# Trust directions
TRUST_DIRECTIONS: dict[int, str] = {
    0: "Disabled",
    1: "Inbound",
    2: "Outbound",
    3: "Bidirectional",
}

# Trust types
TRUST_TYPES: dict[int, str] = {
    1: "Downlevel (Windows NT)",
    2: "Uplevel (Active Directory)",
    3: "MIT Kerberos",
    4: "DCE",
}

# Trust attributes bitmask
TRUST_ATTRIBUTES: dict[int, str] = {
    0x00000001: "NON_TRANSITIVE",
    0x00000002: "UPLEVEL_ONLY",
    0x00000004: "QUARANTINED_DOMAIN",  # SID Filtering enforced
    0x00000008: "FOREST_TRANSITIVE",
    0x00000010: "CROSS_ORGANIZATION",
    0x00000020: "WITHIN_FOREST",
    0x00000040: "TREAT_AS_EXTERNAL",
    0x00000080: "USES_RC4_ENCRYPTION",
    0x00000200: "CROSS_ORGANIZATION_NO_TGT_DELEGATION",
    0x00000400: "PIM_TRUST",
    0x00000800: "CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION",
}

# Well-known SIDs (universal across AD domains)
WELL_KNOWN_SIDS: dict[str, tuple[str, str]] = {
    "S-1-0-0": ("Nobody", "Group"),
    "S-1-1-0": ("Everyone", "Group"),
    "S-1-2-0": ("Local", "Group"),
    "S-1-3-0": ("Creator Owner", "User"),
    "S-1-3-1": ("Creator Group", "Group"),
    "S-1-5-4": ("Interactive", "Group"),
    "S-1-5-7": ("Anonymous Logon", "Group"),
    "S-1-5-9": ("Enterprise Domain Controllers", "Group"),
    "S-1-5-10": ("Principal Self", "User"),
    "S-1-5-11": ("Authenticated Users", "Group"),
    "S-1-5-14": ("Remote Interactive Logon", "Group"),
    "S-1-5-15": ("This Organization", "Group"),
    "S-1-5-18": ("Local System", "User"),
    "S-1-5-19": ("Local Service", "User"),
    "S-1-5-20": ("Network Service", "User"),
    "S-1-5-32-544": ("BUILTIN\\Administrators", "Group"),
    "S-1-5-32-545": ("BUILTIN\\Users", "Group"),
    "S-1-5-32-546": ("BUILTIN\\Guests", "Group"),
    "S-1-5-32-547": ("BUILTIN\\Power Users", "Group"),
    "S-1-5-32-548": ("BUILTIN\\Account Operators", "Group"),
    "S-1-5-32-549": ("BUILTIN\\Server Operators", "Group"),
    "S-1-5-32-550": ("BUILTIN\\Print Operators", "Group"),
    "S-1-5-32-551": ("BUILTIN\\Backup Operators", "Group"),
    "S-1-5-32-552": ("BUILTIN\\Replicator", "Group"),
    "S-1-5-32-554": ("BUILTIN\\Pre-Windows 2000 Compatible Access", "Group"),
    "S-1-5-32-555": ("BUILTIN\\Remote Desktop Users", "Group"),
    "S-1-5-32-556": ("BUILTIN\\Network Configuration Operators", "Group"),
    "S-1-5-32-557": ("BUILTIN\\Incoming Forest Trust Builders", "Group"),
    "S-1-5-32-560": ("BUILTIN\\Windows Authorization Access Group", "Group"),
    "S-1-5-32-561": ("BUILTIN\\Terminal Server License Servers", "Group"),
    "S-1-5-32-562": ("BUILTIN\\Distributed COM Users", "Group"),
    "S-1-5-32-574": ("BUILTIN\\Certificate Service DCOM Access", "Group"),
    "S-1-5-32-575": ("BUILTIN\\RDS Remote Access Servers", "Group"),
    "S-1-5-32-578": ("BUILTIN\\Hyper-V Administrators", "Group"),
    "S-1-5-32-580": ("BUILTIN\\Remote Management Users", "Group"),
}

# Built-in principals that are expected to have high rights by design in AD.
# We still track them if needed, or tag/skip noisy default ACEs (SYSTEM / SELF / CREATOR OWNER).
NOISY_SYSTEM_SIDS: set[str] = {
    "S-1-3-0",   # Creator Owner
    "S-1-5-10",  # Principal Self
    "S-1-5-18",  # Local System
    "S-1-5-9",   # Enterprise Domain Controllers
}

# Built-in Tier-0 well-known SIDs & domain-relative RIDs
TIER0_WELL_KNOWN_SIDS: set[str] = {
    "S-1-5-32-544",  # Administrators
    "S-1-5-32-548",  # Account Operators
    "S-1-5-32-549",  # Server Operators
    "S-1-5-32-550",  # Print Operators
    "S-1-5-32-551",  # Backup Operators
}

TIER0_DOMAIN_RIDS: set[str] = {
    "500",  # Built-in Administrator
    "502",  # krbtgt
    "512",  # Domain Admins
    "516",  # Domain Controllers
    "518",  # Schema Admins
    "519",  # Enterprise Admins
    "521",  # Read-only Domain Controllers
    "526",  # Key Admins
    "527",  # Enterprise Key Admins
}

# Active Directory Schema / Extended Rights GUIDs (lowercase canonical form)
GUID_USER_FORCE_CHANGE_PASSWORD = "00299570-246d-11d0-a768-00aa006e0529"
GUID_MEMBER_ATTR = "bf9679c0-0de6-11d0-a285-00aa003049e2"
GUID_SPN_ATTR = "f3a64788-5306-11d1-a9c5-0000f80367c1"
GUID_KEY_CREDENTIAL_LINK = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
GUID_ALLOWED_TO_ACT_ON_BEHALF = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
GUID_DS_REPLICATION_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GUID_DS_REPLICATION_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
GUID_DS_REPLICATION_GET_CHANGES_FILTERED = "89e95b76-444d-4c62-991a-0facbeda640c"
GUID_LAPS_LEGACY_PWD = "e362ed86-b728-0842-b27d-2dea7a9df218"
GUID_WINDOWS_LAPS_PWD = "4c51e316-202c-43b5-9c1d-4d5e373a82c9"
GUID_WINDOWS_LAPS_ENC_PWD = "32920693-5a1f-4d02-a309-64a46a7d39f5"
GUID_GPLINK_ATTR = "f30e3bbe-9ff0-11d1-b603-0000f80367c1"


def decode_uac(uac: int | None) -> list[str]:
    """Decode UserAccountControl integer bitmask into flag names."""
    if uac is None:
        return []
    return [name for bit, name in UAC_FLAGS.items() if (uac & bit) != 0]


def decode_encryption_types(enc: int | None) -> list[str]:
    """Decode msDS-SupportedEncryptionTypes bitmask."""
    if enc is None or enc == 0:
        return []
    return [name for bit, name in ENCRYPTION_TYPES.items() if (enc & bit) != 0]


def decode_trust_attributes(attrs: int | None) -> list[str]:
    """Decode trustAttributes bitmask."""
    if attrs is None:
        return []
    return [name for bit, name in TRUST_ATTRIBUTES.items() if (attrs & bit) != 0]


def filetime_to_iso(value: Any) -> str | None:
    """
    Convert Windows FILETIME (100ns intervals since 1601-01-01) or datetime to ISO-8601 UTC string.
    Returns None for unset / never / sentinel values (0 or 9223372036854775807).
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.year <= 1601:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    try:
        ticks = int(value)
    except (ValueError, TypeError):
        return None
    if ticks <= 0 or ticks >= 9223372036854775807:
        return None
    unix_ts = (ticks / 10_000_000) - _FILETIME_EPOCH_DIFF_SECONDS
    if unix_ts <= 0:
        return None
    try:
        dt = datetime.fromtimestamp(unix_ts, tz=timezone.utc)
        return dt.isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def is_tier0_sid(sid: str | None, domain_sid: str | None = None) -> bool:
    """Check whether a SID belongs to a well-known Tier-0 security principal."""
    if not sid:
        return False
    if sid in TIER0_WELL_KNOWN_SIDS:
        return True
    if domain_sid and sid == domain_sid:
        return True
    if domain_sid and sid.startswith(domain_sid + "-"):
        rid = sid.rsplit("-", 1)[-1]
        if rid in TIER0_DOMAIN_RIDS:
            return True
    return False


# === Section 2: Binary SID/GUID/DACL Parser ===
"""
Pure-Python MS-DTYP binary parsers for Active Directory:
  - Security Identifier (SID)
  - Mixed-endian GUID
  - Security Descriptor (nTSecurityDescriptor / msDS-AllowedToActOnBehalfOfOtherIdentity)

Strictly read-only offline binary parsing. No network or AD write operations.
"""


import struct
from dataclasses import dataclass
from typing import Any


# Security Descriptor Control Flags
SE_DACL_PRESENT = 0x0004
SE_DACL_PROTECTED = 0x1000

# ACE Types
ACCESS_ALLOWED_ACE_TYPE = 0x00
ACCESS_DENIED_ACE_TYPE = 0x01
ACCESS_ALLOWED_OBJECT_ACE_TYPE = 0x05
ACCESS_DENIED_OBJECT_ACE_TYPE = 0x06

# ACE Flags
INHERIT_ONLY_ACE = 0x08
INHERITED_ACE = 0x10

# Object ACE Flags
ACE_OBJECT_TYPE_PRESENT = 0x01
ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x02

# Access Mask bits (Active Directory)
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
WRITE_DACL = 0x00040000
WRITE_OWNER = 0x00080000
ADS_RIGHT_DS_CREATE_CHILD = 0x00000001
ADS_RIGHT_DS_DELETE_CHILD = 0x00000002
ADS_RIGHT_DS_SELF = 0x00000008
ADS_RIGHT_DS_READ_PROP = 0x00000010
ADS_RIGHT_DS_WRITE_PROP = 0x00000020
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
FULL_AD_CONTROL = 0x000F01FF


@dataclass(frozen=True)
class ParsedAce:
    principal_sid: str
    right: str
    is_inherited: bool
    object_type_guid: str | None = None


@dataclass(frozen=True)
class ParsedSecurityDescriptor:
    owner_sid: str | None
    group_sid: str | None
    dacl_protected: bool
    aces: list[ParsedAce]


def parse_sid(data: bytes | bytearray, offset: int = 0) -> tuple[str, int]:
    """
    Parse a binary Windows SID starting at `offset`.
    Returns `(sid_string, bytes_consumed)`.
    """
    if len(data) - offset < 8:
        raise ValueError("Truncated SID header")
    revision = data[offset]
    sub_authority_count = data[offset + 1]
    expected_len = 8 + 4 * sub_authority_count
    if len(data) - offset < expected_len:
        raise ValueError("Truncated SID sub-authorities")

    # 6-byte big-endian IdentifierAuthority
    auth_bytes = data[offset + 2 : offset + 8]
    identifier_authority = int.from_bytes(auth_bytes, byteorder="big")

    sub_authorities: list[int] = []
    pos = offset + 8
    for _ in range(sub_authority_count):
        (sub_auth,) = struct.unpack_from("<I", data, pos)
        sub_authorities.append(sub_auth)
        pos += 4

    sid_str = f"S-{revision}-{identifier_authority}"
    if sub_authorities:
        sid_str += "-" + "-".join(str(x) for x in sub_authorities)
    return sid_str, expected_len


def sid_bytes_to_str(raw: bytes | str | None) -> str | None:
    """Safely convert raw LDAP objectSid bytes (or existing string) to S-1-5-... string."""
    if raw is None:
        return None
    if isinstance(raw, str):
        if raw.startswith("S-"):
            return raw
        raw = raw.encode("latin-1")
    try:
        sid, _ = parse_sid(raw, 0)
        return sid
    except ValueError:
        return None


def parse_guid(data: bytes | bytearray, offset: int = 0) -> str:
    """Parse a 16-byte Windows mixed-endian GUID into lowercase canonical string."""
    if len(data) - offset < 16:
        raise ValueError("Truncated GUID")
    d1, d2, d3 = struct.unpack_from("<IHH", data, offset)
    d4 = data[offset + 8 : offset + 16]
    return (
        f"{d1:08x}-{d2:04x}-{d3:04x}-"
        f"{d4[0]:02x}{d4[1]:02x}-"
        f"{d4[2]:02x}{d4[3]:02x}{d4[4]:02x}{d4[5]:02x}{d4[6]:02x}{d4[7]:02x}"
    )


def guid_bytes_to_str(raw: bytes | str | None) -> str | None:
    """Safely convert raw LDAP objectGUID bytes to canonical UUID string."""
    if raw is None:
        return None
    if isinstance(raw, str):
        cleaned = raw.strip("{}").lower()
        if len(cleaned) == 36 and cleaned.count("-") == 4:
            return cleaned
        raw = raw.encode("latin-1")
    if len(raw) < 16:
        return None
    try:
        return parse_guid(raw, 0)
    except ValueError:
        return None


def _is_default_high_priv_sid(sid: str, domain_sid: str | None) -> bool:
    """Check if a SID is a noisy system principal or expected default domain admin principal."""
    if sid in NOISY_SYSTEM_SIDS:
        return True
    if sid == "S-1-5-32-544":  # BUILTIN\Administrators
        return True
    if domain_sid and sid.startswith(domain_sid + "-"):
        rid = sid.rsplit("-", 1)[-1]
        if rid in {"512", "519", "516"}:  # Domain Admins, Enterprise Admins, DCs
            return True
    return False


def parse_security_descriptor(
    raw: bytes | bytearray | None,
    target_type: str,
    domain_sid: str | None = None,
    include_default_admins: bool = False,
) -> ParsedSecurityDescriptor:
    """
    Parse a binary Windows SECURITY_DESCRIPTOR (`nTSecurityDescriptor`) into
    actionable AD security control relationships.

    Respects:
      - SE_DACL_PROTECTED flag
      - INHERIT_ONLY_ACE (skipped on the object itself)
      - Deny ACEs (recorded so matching Allow ACEs are suppressed)
      - Specific AD ObjectType GUIDs (ForceChangePassword, WriteMembers, WriteSPN,
        WriteKeyCredentialLink, WriteAllowedToAct, DCSync, ReadLAPSPassword, WriteGPLink)
    """
    if not raw or len(raw) < 20:
        return ParsedSecurityDescriptor(None, None, False, [])

    revision, _sbz1, control, off_owner, off_group, _off_sacl, off_dacl = struct.unpack_from(
        "<BBHIIII", raw, 0
    )
    if revision != 1:
        return ParsedSecurityDescriptor(None, None, False, [])

    owner_sid: str | None = None
    if off_owner and off_owner < len(raw):
        try:
            owner_sid, _ = parse_sid(raw, off_owner)
        except ValueError:
            owner_sid = None

    group_sid: str | None = None
    if off_group and off_group < len(raw):
        try:
            group_sid, _ = parse_sid(raw, off_group)
        except ValueError:
            group_sid = None

    dacl_protected = bool(control & SE_DACL_PROTECTED)
    aces_out: list[ParsedAce] = []

    # Record owner relationship if non-default
    if owner_sid and (include_default_admins or not _is_default_high_priv_sid(owner_sid, domain_sid)):
        aces_out.append(ParsedAce(principal_sid=owner_sid, right="Owns", is_inherited=False))

    if not (control & SE_DACL_PRESENT) or not off_dacl or off_dacl + 8 > len(raw):
        return ParsedSecurityDescriptor(owner_sid, group_sid, dacl_protected, aces_out)

    _acl_rev, _sbz1_a, acl_size, ace_count, _sbz2_a = struct.unpack_from("<BBHHH", raw, off_dacl)
    pos = off_dacl + 8
    dacl_end = min(len(raw), off_dacl + acl_size)

    # Track denied (sid, right_category_or_guid) and DCSync replication pair per principal
    denied_masks: dict[str, int] = {}
    denied_guids: set[tuple[str, str]] = set()
    dcsync_tracker: dict[str, set[str]] = {}
    dcsync_inherited: dict[str, bool] = {}

    raw_allow_entries: list[tuple[str, int, str | None, bool]] = []

    for _ in range(ace_count):
        if pos + 4 > dacl_end:
            break
        ace_type, ace_flags, ace_size = struct.unpack_from("<BBH", raw, pos)
        if ace_size < 8 or pos + ace_size > dacl_end:
            break

        ace_end = pos + ace_size

        # Skip INHERIT_ONLY ACEs: they don't apply to this object itself.
        if ace_flags & INHERIT_ONLY_ACE:
            pos = ace_end
            continue

        is_inherited = bool(ace_flags & INHERITED_ACE)

        if ace_type in (ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE):
            (mask,) = struct.unpack_from("<I", raw, pos + 4)
            try:
                sid, _ = parse_sid(raw, pos + 8)
            except ValueError:
                pos = ace_end
                continue
            if ace_type == ACCESS_DENIED_ACE_TYPE:
                denied_masks[sid] = denied_masks.get(sid, 0) | mask
            else:
                raw_allow_entries.append((sid, mask, None, is_inherited))

        elif ace_type in (ACCESS_ALLOWED_OBJECT_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE):
            if pos + 12 > ace_end:
                pos = ace_end
                continue
            mask, obj_flags = struct.unpack_from("<II", raw, pos + 4)
            cursor = pos + 12
            obj_guid: str | None = None
            if obj_flags & ACE_OBJECT_TYPE_PRESENT:
                if cursor + 16 > ace_end:
                    pos = ace_end
                    continue
                obj_guid = parse_guid(raw, cursor)
                cursor += 16
            if obj_flags & ACE_INHERITED_OBJECT_TYPE_PRESENT:
                if cursor + 16 > ace_end:
                    pos = ace_end
                    continue
                cursor += 16
            try:
                sid, _ = parse_sid(raw, cursor)
            except ValueError:
                pos = ace_end
                continue

            if ace_type == ACCESS_DENIED_OBJECT_ACE_TYPE:
                if obj_guid:
                    denied_guids.add((sid, obj_guid))
                else:
                    denied_masks[sid] = denied_masks.get(sid, 0) | mask
            else:
                raw_allow_entries.append((sid, mask, obj_guid, is_inherited))

        pos = ace_end

    seen_edges: set[tuple[str, str]] = {(a.principal_sid, a.right) for a in aces_out}

    def _emit(sid: str, right: str, inherited: bool, guid: str | None = None) -> None:
        key = (sid, right)
        if key not in seen_edges:
            seen_edges.add(key)
            aces_out.append(
                ParsedAce(
                    principal_sid=sid,
                    right=right,
                    is_inherited=inherited,
                    object_type_guid=guid,
                )
            )

    for sid, mask, obj_guid, is_inherited in raw_allow_entries:
        if not include_default_admins and _is_default_high_priv_sid(sid, domain_sid):
            continue

        # Subtract unconditionally denied mask bits for this principal
        effective_mask = mask & ~denied_masks.get(sid, 0)
        if effective_mask == 0:
            continue
        if obj_guid and (sid, obj_guid) in denied_guids:
            continue

        # 1. GenericAll / Full Control (only when not scoped to a narrow ObjectType)
        if obj_guid is None and ((effective_mask & GENERIC_ALL) or (effective_mask & FULL_AD_CONTROL) == FULL_AD_CONTROL):
            _emit(sid, "GenericAll", is_inherited)
            if target_type == "Domain":
                _emit(sid, "DCSync", is_inherited)
            continue

        # 2. WriteDacl & WriteOwner
        if effective_mask & WRITE_DACL:
            _emit(sid, "WriteDacl", is_inherited)
        if effective_mask & WRITE_OWNER:
            _emit(sid, "WriteOwner", is_inherited)

        # 3. GenericWrite / Blanket WriteProperty
        if obj_guid is None and ((effective_mask & GENERIC_WRITE) or (effective_mask & ADS_RIGHT_DS_WRITE_PROP)):
            _emit(sid, "GenericWrite", is_inherited)

        # 4. AllExtendedRights
        if obj_guid is None and (effective_mask & ADS_RIGHT_DS_CONTROL_ACCESS):
            if target_type in ("User", "Computer", "Domain"):
                _emit(sid, "AllExtendedRights", is_inherited)
            if target_type == "Domain":
                _emit(sid, "DCSync", is_inherited)

        # 5. Specific Property Write / Self-Write rights
        if obj_guid and (effective_mask & ADS_RIGHT_DS_WRITE_PROP):
            if obj_guid == GUID_MEMBER_ATTR and target_type == "Group":
                _emit(sid, "WriteMembers", is_inherited, obj_guid)
            elif obj_guid == GUID_SPN_ATTR and target_type in ("User", "Computer"):
                _emit(sid, "WriteSPN", is_inherited, obj_guid)
            elif obj_guid == GUID_KEY_CREDENTIAL_LINK and target_type in ("User", "Computer"):
                _emit(sid, "WriteKeyCredentialLink", is_inherited, obj_guid)
            elif obj_guid == GUID_ALLOWED_TO_ACT_ON_BEHALF and target_type == "Computer":
                _emit(sid, "WriteAllowedToAct", is_inherited, obj_guid)
            elif obj_guid == GUID_GPLINK_ATTR and target_type in ("OU", "Domain"):
                _emit(sid, "WriteGPLink", is_inherited, obj_guid)

        if obj_guid == GUID_MEMBER_ATTR and (effective_mask & ADS_RIGHT_DS_SELF) and target_type == "Group":
            _emit(sid, "AddSelf", is_inherited, obj_guid)

        # 6. Specific Extended Rights
        if obj_guid and (effective_mask & ADS_RIGHT_DS_CONTROL_ACCESS):
            if obj_guid == GUID_USER_FORCE_CHANGE_PASSWORD and target_type == "User":
                _emit(sid, "ForceChangePassword", is_inherited, obj_guid)
            elif obj_guid in (GUID_DS_REPLICATION_GET_CHANGES, GUID_DS_REPLICATION_GET_CHANGES_ALL) and target_type == "Domain":
                dcsync_tracker.setdefault(sid, set()).add(obj_guid)
                dcsync_inherited[sid] = dcsync_inherited.get(sid, True) and is_inherited

        # 7. LAPS Password Read rights (Computer objects)
        if obj_guid in (GUID_LAPS_LEGACY_PWD, GUID_WINDOWS_LAPS_PWD, GUID_WINDOWS_LAPS_ENC_PWD):
            if (effective_mask & ADS_RIGHT_DS_READ_PROP) and target_type == "Computer":
                _emit(sid, "ReadLAPSPassword", is_inherited, obj_guid)

    # Emit DCSync only when principal has BOTH Get-Changes AND Get-Changes-All
    for sid, guids in dcsync_tracker.items():
        if (
            GUID_DS_REPLICATION_GET_CHANGES in guids
            and GUID_DS_REPLICATION_GET_CHANGES_ALL in guids
        ):
            _emit(sid, "DCSync", dcsync_inherited.get(sid, False))

    return ParsedSecurityDescriptor(
        owner_sid=owner_sid,
        group_sid=group_sid,
        dacl_protected=dacl_protected,
        aces=aces_out,
    )


def parse_rbcd_allowed_principals(raw: bytes | bytearray | None) -> list[str]:
    """
    Parse `msDS-AllowedToActOnBehalfOfOtherIdentity` binary Security Descriptor
    and return all principal SIDs allowed to delegate via RBCD.
    """
    if not raw or len(raw) < 20:
        return []
    revision, _sbz1, control, _off_owner, _off_group, _off_sacl, off_dacl = struct.unpack_from(
        "<BBHIIII", raw, 0
    )
    if revision != 1 or not (control & SE_DACL_PRESENT) or not off_dacl or off_dacl + 8 > len(raw):
        return []

    _acl_rev, _sbz1_a, acl_size, ace_count, _sbz2_a = struct.unpack_from("<BBHHH", raw, off_dacl)
    pos = off_dacl + 8
    dacl_end = min(len(raw), off_dacl + acl_size)
    principals: list[str] = []

    for _ in range(ace_count):
        if pos + 4 > dacl_end:
            break
        ace_type, _ace_flags, ace_size = struct.unpack_from("<BBH", raw, pos)
        if ace_size < 8 or pos + ace_size > dacl_end:
            break
        if ace_type == ACCESS_ALLOWED_ACE_TYPE:
            try:
                sid, _ = parse_sid(raw, pos + 8)
                if sid not in principals:
                    principals.append(sid)
            except ValueError:
                pass
        pos += ace_size

    return principals


# === Section 3: Read-Only Safe LDAP Collector ===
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


import logging
import re
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterator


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


# === Section 4: Offline Mock Generator ===
"""
Realistic Enterprise AD Snapshot Generator for BloodDog.
Generates a complete Schema v1 snapshot with realistic OUs, GPOs, Users, Groups,
Computers, Trusts, ACL paths, Delegation risks, and Kerberos hygiene findings
for offline testing and UI demonstration.
"""


from datetime import datetime, timedelta, timezone
from typing import Any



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

# === Section 5: Standalone CLI with Interactive Guided Wizard ===

def _save_snapshot(snapshot: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if output_path.suffix == ".gz":
        with gzip.open(output_path, "wb", compresslevel=6) as fh:
            fh.write(payload)
    else:
        output_path.write_bytes(payload)


def _interactive_wizard() -> list[str]:
    print("================================================================")
    print("  BloodDog AD 域只读采集向导 (直接按提示输入，无需记命令行参数)")
    print("  * 仅使用普通只读域账号即可，严格只读，绝不修改任何域控数据")
    print("================================================================")
    domain = input("1. 请输入 AD 域名 (例如 corp.local): ").strip()
    dc = input("2. 请输入域控 IP 或主机名 (例如 10.0.0.10): ").strip()
    user = input("3. 请输入普通域账号 (例如 audit_user 或 CORP\\audit_user): ").strip()
    proto = input("4. 连接方式 [1=LDAPS 636(推荐) / 2=StartTLS 389 / 3=明文LDAP 389] (默认 1): ").strip() or "1"
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_dom = re.sub(r"[^A-Za-z0-9._-]", "_", domain or "ad")
    default_out = f"ad_snapshot_{safe_dom}_{ts}.json.gz"
    out_file = input(f"5. 输出文件名 (直接回车默认 {default_out}): ").strip() or default_out
    argv = ["-d", domain, "--dc", dc, "-u", user, "-o", out_file]
    if proto == "2":
        argv.append("--starttls")
    elif proto == "3":
        argv.append("--plaintext")
    return argv


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ad_collect.py",
        description="BloodDog — 单文件 AD 域身份资产只读采集器 (无参数运行将启动交互向导)",
    )
    parser.add_argument("--mock", action="store_true", help="离线生成模拟企业 AD 快照用于测试")
    parser.add_argument("-d", "--domain", help="AD 域名 (例如 corp.local)")
    parser.add_argument("--dc", help="域控 IP 或主机名")
    parser.add_argument("-u", "--username", help="普通只读域账号")
    parser.add_argument("-p", "--password", help="域账号密码 (不填则隐藏交互输入)")
    parser.add_argument("-o", "--output", default="ad_snapshot.json.gz", help="输出路径 (.json.gz 或 .json)")
    parser.add_argument("--port", type=int, help="自定义端口")
    parser.add_argument("--starttls", action="store_true", help="389 端口 StartTLS")
    parser.add_argument("--plaintext", action="store_true", help="明文 LDAP 389")
    parser.add_argument("--verify-tls", action="store_true", help="严格校验 TLS 证书")
    parser.add_argument("--auth", choices=["auto", "ntlm", "simple"], default="auto", help="认证方式")
    parser.add_argument("--base-dn", help="自定义 Base DN")
    parser.add_argument("--page-size", type=int, default=500, help="分页大小 (默认 500)")
    parser.add_argument("--delay", type=float, default=0.05, help="分页限流秒数 (默认 0.05)")
    parser.add_argument("--max-objects", type=int, default=100_000, help="最大采集对象数保护上限")
    parser.add_argument("-v", "--verbose", action="store_true", help="调试日志")
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    if len(raw_argv) == 0 and sys.stdin.isatty():
        raw_argv = _interactive_wizard()

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    log = logging.getLogger("bloodog.ad")
    out_path = Path(args.output)

    if args.mock:
        snap = generate_mock_snapshot(domain=args.domain or "CORP.LOCAL")
        _save_snapshot(snap, out_path)
        log.info("模拟 AD 快照已生成: %s (%d 节点, %d 边)", out_path, len(snap["nodes"]), len(snap["edges"]))
        return 0

    missing = [f for f, v in [("-d/--domain", args.domain), ("--dc", args.dc), ("-u/--username", args.username)] if not v]
    if missing:
        parser.error(f"缺少必需参数: {', '.join(missing)} (直接无参数运行可进入交互向导)")

    password = args.password if args.password is not None else getpass.getpass(f"请输入域账号 {args.username} 的密码: ")
    use_ldaps = not args.plaintext and not args.starttls
    cfg = CollectorConfig(
        dc_host=args.dc,
        domain=args.domain,
        username=args.username,
        password=password,
        port=args.port,
        use_ldaps=use_ldaps,
        use_starttls=args.starttls,
        insecure_tls=not args.verify_tls,
        auth_method=args.auth,
        page_size=max(50, min(args.page_size, 1000)),
        throttle_seconds=max(0.0, args.delay),
        max_objects=max(100, args.max_objects),
        base_dn=args.base_dn,
    )
    try:
        snap = SafeADCollector(cfg).collect()
    except Exception as exc:
        log.error("采集失败: %s", exc)
        return 1

    _save_snapshot(snap, out_path)
    log.info("采集完成！快照已保存至: %s (%.1f KB)", out_path.resolve(), out_path.stat().st_size / 1024)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
