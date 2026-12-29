"""
BloodDog AD Snapshot Schema v1 constants, well-known SIDs, UAC flags, and AD GUIDs.
Pure Python standard library only.
"""

from __future__ import annotations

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
