"""
Pure-Python MS-DTYP binary parsers for Active Directory:
  - Security Identifier (SID)
  - Mixed-endian GUID
  - Security Descriptor (nTSecurityDescriptor / msDS-AllowedToActOnBehalfOfOtherIdentity)

Strictly read-only offline binary parsing. No network or AD write operations.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

from ad_schema import (
    GUID_ALLOWED_TO_ACT_ON_BEHALF,
    GUID_DS_REPLICATION_GET_CHANGES,
    GUID_DS_REPLICATION_GET_CHANGES_ALL,
    GUID_GPLINK_ATTR,
    GUID_KEY_CREDENTIAL_LINK,
    GUID_LAPS_LEGACY_PWD,
    GUID_MEMBER_ATTR,
    GUID_SPN_ATTR,
    GUID_USER_FORCE_CHANGE_PASSWORD,
    GUID_WINDOWS_LAPS_ENC_PWD,
    GUID_WINDOWS_LAPS_PWD,
    NOISY_SYSTEM_SIDS,
)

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
