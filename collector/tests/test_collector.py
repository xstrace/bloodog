"""Unit tests for BloodDog binary SID/GUID/ACL parsers, schema helpers, and mock generator."""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from acl_parser import (
    ACCESS_ALLOWED_ACE_TYPE,
    ACCESS_ALLOWED_OBJECT_ACE_TYPE,
    ACCESS_DENIED_ACE_TYPE,
    ACE_OBJECT_TYPE_PRESENT,
    ADS_RIGHT_DS_CONTROL_ACCESS,
    ADS_RIGHT_DS_WRITE_PROP,
    GENERIC_ALL,
    INHERITED_ACE,
    INHERIT_ONLY_ACE,
    SE_DACL_PRESENT,
    SE_DACL_PROTECTED,
    WRITE_DACL,
    parse_guid,
    parse_rbcd_allowed_principals,
    parse_security_descriptor,
    parse_sid,
)
from ad_schema import (
    GUID_DS_REPLICATION_GET_CHANGES,
    GUID_DS_REPLICATION_GET_CHANGES_ALL,
    GUID_MEMBER_ATTR,
    GUID_USER_FORCE_CHANGE_PASSWORD,
    decode_uac,
    filetime_to_iso,
    is_tier0_sid,
)
from mock_generator import generate_mock_snapshot


def _encode_sid(sid_str: str) -> bytes:
    parts = sid_str.split("-")
    assert parts[0] == "S"
    rev = int(parts[1])
    auth = int(parts[2])
    subs = [int(x) for x in parts[3:]]
    out = bytes([rev, len(subs)]) + auth.to_bytes(6, "big")
    for s in subs:
        out += struct.pack("<I", s)
    return out


def _encode_guid(guid_str: str) -> bytes:
    hex_parts = guid_str.split("-")
    d1 = int(hex_parts[0], 16)
    d2 = int(hex_parts[1], 16)
    d3 = int(hex_parts[2], 16)
    d4 = bytes.fromhex(hex_parts[3] + hex_parts[4])
    return struct.pack("<IHH", d1, d2, d3) + d4


def _build_sd(owner_sid: str, aces_bytes: list[bytes], protected: bool = False) -> bytes:
    owner_b = _encode_sid(owner_sid)
    dacl_body = b"".join(aces_bytes)
    dacl_hdr = struct.pack("<BBHHH", 2, 0, 8 + len(dacl_body), len(aces_bytes), 0)
    dacl_b = dacl_hdr + dacl_body

    off_owner = 20
    off_dacl = off_owner + len(owner_b)
    control = SE_DACL_PRESENT | (SE_DACL_PROTECTED if protected else 0)
    hdr = struct.pack("<BBHIIII", 1, 0, control, off_owner, 0, 0, off_dacl)
    return hdr + owner_b + dacl_b


def _std_ace(ace_type: int, flags: int, mask: int, sid: str) -> bytes:
    sid_b = _encode_sid(sid)
    size = 8 + len(sid_b)
    return struct.pack("<BBHI", ace_type, flags, size, mask) + sid_b


def _obj_ace(ace_type: int, flags: int, mask: int, guid: str, sid: str) -> bytes:
    guid_b = _encode_guid(guid)
    sid_b = _encode_sid(sid)
    size = 12 + len(guid_b) + len(sid_b)
    return struct.pack("<BBHII", ace_type, flags, size, mask, ACE_OBJECT_TYPE_PRESENT) + guid_b + sid_b


class TestBloodDogParsers(unittest.TestCase):
    DOMAIN_SID = "S-1-5-21-1000-2000-3000"

    def test_sid_roundtrip(self) -> None:
        sid = f"{self.DOMAIN_SID}-1105"
        raw = _encode_sid(sid)
        parsed, length = parse_sid(raw)
        self.assertEqual(parsed, sid)
        self.assertEqual(length, len(raw))

    def test_guid_roundtrip(self) -> None:
        raw = _encode_guid(GUID_USER_FORCE_CHANGE_PASSWORD)
        self.assertEqual(parse_guid(raw), GUID_USER_FORCE_CHANGE_PASSWORD)

    def test_acl_generic_all_and_deny_precedence(self) -> None:
        u1 = f"{self.DOMAIN_SID}-1201"
        u2 = f"{self.DOMAIN_SID}-1202"
        da = f"{self.DOMAIN_SID}-512"

        aces = [
            # Denied WriteDacl on u2
            _std_ace(ACCESS_DENIED_ACE_TYPE, 0, WRITE_DACL, u2),
            # Allowed WriteDacl on u2 -> should be suppressed by Deny
            _std_ace(ACCESS_ALLOWED_ACE_TYPE, 0, WRITE_DACL, u2),
            # Allowed GenericAll on u1 -> should appear
            _std_ace(ACCESS_ALLOWED_ACE_TYPE, INHERITED_ACE, GENERIC_ALL, u1),
            # INHERIT_ONLY ACE on u2 -> should be skipped
            _std_ace(ACCESS_ALLOWED_ACE_TYPE, INHERIT_ONLY_ACE, GENERIC_ALL, u2),
        ]
        sd = _build_sd(da, aces, protected=True)
        parsed = parse_security_descriptor(sd, target_type="User", domain_sid=self.DOMAIN_SID)

        self.assertTrue(parsed.dacl_protected)
        self.assertEqual(parsed.owner_sid, da)
        rights = {(a.principal_sid, a.right, a.is_inherited) for a in parsed.aces}
        self.assertIn((u1, "GenericAll", True), rights)
        self.assertNotIn((u2, "WriteDacl", False), rights)
        self.assertNotIn((u2, "GenericAll", False), rights)

    def test_acl_object_guids_dcsync_and_write_members(self) -> None:
        sync_user = f"{self.DOMAIN_SID}-1304"
        half_sync = f"{self.DOMAIN_SID}-1305"
        da = f"{self.DOMAIN_SID}-512"

        aces = [
            _obj_ace(ACCESS_ALLOWED_OBJECT_ACE_TYPE, 0, ADS_RIGHT_DS_CONTROL_ACCESS, GUID_DS_REPLICATION_GET_CHANGES, sync_user),
            _obj_ace(ACCESS_ALLOWED_OBJECT_ACE_TYPE, 0, ADS_RIGHT_DS_CONTROL_ACCESS, GUID_DS_REPLICATION_GET_CHANGES_ALL, sync_user),
            # Only ONE of the two replication rights -> must NOT emit DCSync
            _obj_ace(ACCESS_ALLOWED_OBJECT_ACE_TYPE, 0, ADS_RIGHT_DS_CONTROL_ACCESS, GUID_DS_REPLICATION_GET_CHANGES, half_sync),
        ]
        sd = _build_sd(da, aces)
        parsed = parse_security_descriptor(sd, target_type="Domain", domain_sid=self.DOMAIN_SID)
        rights = {(a.principal_sid, a.right) for a in parsed.aces}
        self.assertIn((sync_user, "DCSync"), rights)
        self.assertNotIn((half_sync, "DCSync"), rights)

        # Group WriteMembers
        helper = f"{self.DOMAIN_SID}-1401"
        grp_sd = _build_sd(
            da,
            [_obj_ace(ACCESS_ALLOWED_OBJECT_ACE_TYPE, 0, ADS_RIGHT_DS_WRITE_PROP, GUID_MEMBER_ATTR, helper)],
        )
        grp_parsed = parse_security_descriptor(grp_sd, target_type="Group", domain_sid=self.DOMAIN_SID)
        self.assertIn((helper, "WriteMembers"), {(a.principal_sid, a.right) for a in grp_parsed.aces})

    def test_rbcd_parser(self) -> None:
        attacker_comp = f"{self.DOMAIN_SID}-1999"
        sd = _build_sd("S-1-5-18", [_std_ace(ACCESS_ALLOWED_ACE_TYPE, 0, GENERIC_ALL, attacker_comp)])
        principals = parse_rbcd_allowed_principals(sd)
        self.assertEqual(principals, [attacker_comp])

    def test_schema_helpers(self) -> None:
        flags = decode_uac(0x00410200)  # NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD | DONT_REQ_PREAUTH
        self.assertIn("DONT_REQ_PREAUTH", flags)
        self.assertIn("DONT_EXPIRE_PASSWORD", flags)
        self.assertIsNone(filetime_to_iso(0))
        self.assertIsNone(filetime_to_iso(9223372036854775807))
        # 2020-01-01T00:00:00Z in FILETIME = 132223104000000000
        self.assertEqual(filetime_to_iso(132223104000000000), "2020-01-01T00:00:00Z")
        self.assertTrue(is_tier0_sid(f"{self.DOMAIN_SID}-512", self.DOMAIN_SID))
        self.assertFalse(is_tier0_sid(f"{self.DOMAIN_SID}-513", self.DOMAIN_SID))

    def test_mock_generator_integrity(self) -> None:
        snap = generate_mock_snapshot("ACME.LOCAL")
        self.assertEqual(snap["schemaVersion"], "1.0")
        self.assertEqual(snap["metadata"]["domain"], "ACME.LOCAL")
        node_ids = {n["id"] for n in snap["nodes"]}
        self.assertGreater(len(node_ids), 35)
        for edge in snap["edges"]:
            self.assertIn(edge["source"], node_ids, f"Dangling source {edge}")
            self.assertIn(edge["target"], node_ids, f"Dangling target {edge}")


if __name__ == "__main__":
    unittest.main()
