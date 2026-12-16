#!/usr/bin/env python3
"""Unit tests and realistic fixtures for riskability.source_adapters.

Run directly with python3 tools/test_source_adapters.py or via unittest.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app" / "riskability" / "bin"))

from riskability import source_adapters as sa  # noqa: E402


EXPECTED_PROFILES = {
    "generic",
    "defender",
    "intune",
    "sccm",
    "crowdstrike",
    "tanium",
    "servicenow",
    "tenable",
    "qualys",
    "osquery",
    "cyclonedx",
    "spdx",
    "cim_inventory",
    "cim_ports",
    "cim_network",
    "cim_vulnerabilities",
    "swinv",
}


class TestProfilesAndApiContract(unittest.TestCase):
    def test_profiles_dict_contains_all_required_profiles(self):
        self.assertIsInstance(sa.PROFILES, dict)
        self.assertEqual(set(sa.PROFILES.keys()), EXPECTED_PROFILES)
        for key, label in sa.PROFILES.items():
            self.assertEqual(key, key.lower())
            self.assertIsInstance(label, str)
            self.assertTrue(label.strip())

    def test_adapt_rejects_invalid_profile_row_and_mapping(self):
        with self.assertRaises(ValueError):
            sa.adapt("nonexistent", {"device_id": "d1"})
        with self.assertRaises(ValueError):
            sa.adapt("", {"device_id": "d1"})
        with self.assertRaises(ValueError):
            sa.adapt("generic", {})
        with self.assertRaises(ValueError):
            sa.adapt("generic", ["not", "a", "dict"])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            sa.adapt("generic", {"kind": "asset", "device_id": "d1"}, "bad-mapping")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            sa.adapt("generic", {"kind": "asset", "device_id": "d1"}, {"device_id": ""})
        with self.assertRaises(ValueError):
            sa.adapt("generic", {"kind": "asset", "device_id": "d1"}, {"device_id": 123})  # type: ignore[dict-item]


class TestParsePayloadStrictness(unittest.TestCase):
    def test_valid_formats_and_auto_detection(self):
        # JSON array.
        rows = sa.parse_payload('[{"a": 1}, {"a": 2}]', "auto")
        self.assertEqual(len(rows), 2)

        # Vendor wrapper with complete metadata.
        wrapped = json.dumps(
            {
                "@odata.count": 2,
                "@odata.nextLink": "",
                "value": [{"DeviceId": "d1"}, {"DeviceId": "d2"}],
            }
        )
        rows = sa.parse_payload(wrapped, "auto")
        self.assertEqual([r["DeviceId"] for r in rows], ["d1", "d2"])

        # Complete CrowdStrike wrapper where offset equals total on single full page.
        cs_complete = json.dumps(
            {
                "meta": {"pagination": {"offset": 1, "limit": 100, "total": 1}},
                "resources": [{"id": "app-1"}],
                "errors": [],
            }
        )
        rows = sa.parse_payload(cs_complete, "json")
        self.assertEqual(len(rows), 1)

        # NDJSON with trailing newline and blank line.
        ndjson = '{"a": 1}\n\n{"a": 2}\n'
        rows = sa.parse_payload(ndjson, "auto")
        self.assertEqual(len(rows), 2)

        # CSV with UTF-8 BOM and semicolon inside a data cell.
        csv_text = '\ufeffDeviceId,SoftwareName,Cpes\nd1,openssl,"cpe:2.3:a:openssl:openssl:3.0:*:*:*:*:*:*:*;cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*"\n'
        rows = sa.parse_payload(csv_text, "auto")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["DeviceId"], "d1")

        # Valid empty CSV with header only.
        self.assertEqual(sa.parse_payload("DeviceId,SoftwareName\n", "csv"), [])

        # Explicit empty JSON array.
        self.assertEqual(sa.parse_payload("[]", "json"), [])

    def test_rejects_empty_nul_and_bad_format(self):
        for bad in ("", "   \n\t  ", "\ufeff   "):
            with self.assertRaises(ValueError):
                sa.parse_payload(bad, "auto")
        with self.assertRaises(ValueError):
            sa.parse_payload('{"a": 1}\x00', "json")
        with self.assertRaises(ValueError):
            sa.parse_payload("a,b\n1,2\n", "xml")
        with self.assertRaises(ValueError):
            sa.parse_payload(123, "auto")  # type: ignore[arg-type]

    def test_rejects_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            sa.parse_payload('{"a": 1, "a": 2}', "json")
        with self.assertRaises(ValueError):
            sa.parse_payload('{"value": [{"nested": {"k": 1, "k": 2}}]}', "json")
        with self.assertRaises(ValueError):
            sa.parse_payload('{"a": 1}\n{"b": 1, "b": 2}\n', "ndjson")

    def test_rejects_duplicate_and_blank_csv_headers(self):
        with self.assertRaises(ValueError):
            sa.parse_payload("DeviceId,DeviceId\n1,2\n", "csv")
        with self.assertRaises(ValueError):
            sa.parse_payload("DeviceId, deviceid \n1,2\n", "csv")
        with self.assertRaises(ValueError):
            sa.parse_payload("DeviceId,,SoftwareName\n1,x,app\n", "csv")

    def test_rejects_nonfinite_json_and_numeric_overflow(self):
        for payload in (
            '{"v": NaN}',
            '{"v": Infinity}',
            '{"v": -Infinity}',
            '{"v": 1e500}',
            '{"v": -1e500}',
            '{"v": ' + ("9" * 40) + "}",
        ):
            with self.assertRaises(ValueError, msg=payload):
                sa.parse_payload(payload, "json")

    def test_rejects_depth_and_size_overflow(self):
        deep = '{"a":' * (sa.MAX_JSON_DEPTH + 5) + "1" + "}" * (sa.MAX_JSON_DEPTH + 5)
        with self.assertRaises(ValueError):
            sa.parse_payload(deep, "json")

        huge_field = '{"a": "' + ("x" * (sa.MAX_FIELD_LENGTH + 1)) + '"}'
        with self.assertRaises(ValueError):
            sa.parse_payload(huge_field, "json")

        too_many_cols = ",".join(f"c{i}" for i in range(sa.MAX_COLUMNS + 2)) + "\n"
        with self.assertRaises(ValueError):
            sa.parse_payload(too_many_cols, "csv")

        orig_rows = sa.MAX_ROWS
        orig_bytes = sa.MAX_PAYLOAD_BYTES
        try:
            sa.MAX_ROWS = 2
            with self.assertRaises(ValueError):
                sa.parse_payload('[{"a":1},{"a":2},{"a":3}]', "json")
            with self.assertRaises(ValueError):
                sa.parse_payload("a,b\n1,2\n3,4\n5,6\n", "csv")
            with self.assertRaises(ValueError):
                sa.parse_payload('{"a":1}\n{"a":2}\n{"a":3}\n', "ndjson")

            sa.MAX_PAYLOAD_BYTES = 16
            with self.assertRaises(ValueError):
                sa.parse_payload('{"device_id": "exceeds-limit"}', "json")
        finally:
            sa.MAX_ROWS = orig_rows
            sa.MAX_PAYLOAD_BYTES = orig_bytes

    def test_rejects_xml_and_html_in_all_modes(self):
        samples = [
            '<?xml version="1.0" encoding="UTF-8"?><HOST_LIST_VM_DETECTION_OUTPUT/>',
            "<NessusClientData_v2><Report/></NessusClientData_v2>",
            '<bom xmlns="http://cyclonedx.org/schema/bom/1.5"></bom>',
            "<!DOCTYPE html><html><body>502 Bad Gateway</body></html>",
        ]
        for sample in samples:
            for fmt in ("auto", "csv", "json", "ndjson"):
                with self.assertRaises(ValueError, msg=f"{fmt} {sample[:24]}"):
                    sa.parse_payload(sample, fmt)

    def test_rejects_ambiguous_and_truncated_csv(self):
        # Non-comma delimiters and single-column input.
        for bad_csv in (
            "DeviceId;SoftwareName;SoftwareVersion\nd1;curl;8.0\n",
            "DeviceId\tSoftwareName\nd1\tcurl\n",
            "DeviceId|SoftwareName\nd1|curl\n",
            "DeviceId,SoftwareName;SoftwareVersion\nd1,curl;8.0\n",
            "OnlyOneColumn\nvalue1\n",
        ):
            with self.assertRaises(ValueError, msg=bad_csv):
                sa.parse_payload(bad_csv, "csv")

        # Truncated CSV with unterminated quote.
        with self.assertRaises(ValueError):
            sa.parse_payload('DeviceId,SoftwareName\nd1,"unclosed\n', "csv")

        # Ragged / truncated row with fewer columns.
        with self.assertRaises(ValueError):
            sa.parse_payload("DeviceId,SoftwareName,SoftwareVersion\nd1,curl\n", "csv")

        # Extra unquoted comma shifting columns.
        with self.assertRaises(ValueError):
            sa.parse_payload("DeviceId,SoftwareName,SoftwareVersion\nd1,Acme, Inc.,1.0\n", "csv")

    def test_rejects_truncated_json_and_ndjson(self):
        with self.assertRaises(ValueError):
            sa.parse_payload('{"value": [{"DeviceId": "d1"}', "auto")
        with self.assertRaises(ValueError):
            sa.parse_payload('{"DeviceId": "d1"}\n{"DeviceId": "d2", "Software', "auto")
        with self.assertRaises(ValueError):
            sa.parse_payload('{"DeviceId": "d1"}\n["not-an-object"]\n', "ndjson")

    def test_rejects_paginated_and_partial_exports(self):
        partial_payloads = [
            # Microsoft Graph / Defender / Intune @odata.nextLink.
            json.dumps({"value": [{"DeviceId": "d1"}], "@odata.nextLink": "https://api.example/next?skiptoken=abc"}),
            # Empty page that still carries nextLink.
            json.dumps({"value": [], "@odata.nextLink": "https://api.example/next"}),
            # Microsoft @odata.count exceeds returned records.
            json.dumps({"value": [{"DeviceId": "d1"}], "@odata.count": 50}),
            # CrowdStrike total exceeds returned resources.
            json.dumps({"meta": {"pagination": {"offset": 0, "limit": 100, "total": 250}}, "resources": [{"id": "1"}]}),
            # CrowdStrike after cursor populated.
            json.dumps({"meta": {"pagination": {"after": "eyJsYXN0IjoiMSJ9"}}, "resources": [{"id": "1"}]}),
            # CrowdStrike non-empty errors.
            json.dumps({"resources": [{"id": "1"}], "errors": [{"code": 403, "message": "denied"}]}),
            # Generic truncated / has_more / is_complete / multi-page / non-zero offset.
            json.dumps({"items": [{"id": "1"}], "truncated": True}),
            json.dumps({"items": [{"id": "1"}], "has_more": True}),
            json.dumps({"items": [{"id": "1"}], "is_complete": False}),
            json.dumps({"items": [{"id": "1"}], "total_pages": 4, "page": 1}),
            json.dumps({"items": [{"id": "1"}], "page": 2}),
            json.dumps({"items": [{"id": "1"}], "offset": 100}),
            json.dumps({"results": [{"id": "1"}], "links": {"next": "https://api.example/p2"}}),
            json.dumps({"results": [{"id": "1"}], "status": "partial"}),
            # Qualys WARNING.URL pagination marker.
            json.dumps(
                {
                    "HOST_LIST_VM_DETECTION_OUTPUT": {
                        "RESPONSE": {
                            "HOST_LIST": {"HOST": [{"ID": "101"}]},
                            "WARNING": {"CODE": "1980", "URL": "https://qualysapi/next?id_min=102"},
                        }
                    }
                }
            ),
            # swinv report marked incomplete.
            json.dumps({"tool": {"name": "swinv"}, "host": {"machine_id": "m1"}, "scan": {"incomplete": True}, "components": []}),
            # CycloneDX marked incomplete.
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "metadata": {"properties": [{"name": "swinv:scan:incomplete", "value": "true"}]},
                    "components": [],
                }
            ),
            # NDJSON stream with truncation footer.
            '{"machine_id": "m1", "name": "curl", "version": "8.0"}\n{"truncated": true}\n',
        ]
        for payload in partial_payloads:
            with self.assertRaises(ValueError, msg=payload[:100]):
                sa.parse_payload(payload, "auto")


class TestGenericAndCanonicalInvariants(unittest.TestCase):
    def test_mapping_dot_paths_and_literals(self):
        row = {
            "endpoint": {"uid": "dev-99", "host": "app-01"},
            "pkg": {"title": "curl", "ver": "8.7.1", "paths": ["/usr/bin/curl"]},
            "ts": 1734280000,
        }
        mapping = {
            "kind": "=software",
            "device_id": "endpoint.uid",
            "hostname": "endpoint.host",
            "name": "pkg.title",
            "version": "pkg.ver",
            "path": "pkg.paths.0",
            "type": "=binary",
            "observed_at": "ts",
            "operation": "=remove",
        }
        out = sa.adapt("generic", row, mapping)
        self.assertEqual(len(out), 1)
        rec = out[0]
        self.assertEqual(rec["kind"], "software")
        self.assertEqual(rec["device_id"], "dev-99")
        self.assertEqual(rec["hostname"], "app-01")
        self.assertEqual(rec["name"], "curl")
        self.assertEqual(rec["version"], "8.7.1")
        self.assertEqual(rec["path"], "/usr/bin/curl")
        self.assertEqual(rec["type"], "binary")
        self.assertEqual(rec["observed_at"], 1734280000)
        self.assertEqual(rec["operation"], "remove")

    def test_never_infers_device_id_from_hostname_ip_or_placeholder(self):
        # Hostname + IP only must fail.
        with self.assertRaises(ValueError):
            sa.adapt("generic", {"kind": "software", "hostname": "web-01", "ip": "10.0.0.5", "name": "nginx"}, {})
        # All-zero placeholder UUID must fail.
        with self.assertRaises(ValueError):
            sa.adapt(
                "generic",
                {"kind": "asset", "device_id": "00000000-0000-0000-0000-000000000000", "hostname": "web-01"},
                {},
            )

    def test_listener_purl_requires_verified_ownership(self):
        base = {
            "kind": "listener",
            "device_id": "dev-1",
            "port": 443,
            "protocol": "TCP",
            "address": "0.0.0.0",
            "executable": "/usr/sbin/nginx",
            "purl": "pkg:deb/ubuntu/nginx@1.24.0-2ubuntu7",
        }
        # Unverified (no confidence or flag) strips purl.
        unverified = sa.adapt("generic", base, {})[0]
        self.assertNotIn("purl", unverified)
        self.assertEqual(unverified["bind_scope"], "wildcard")

        # Medium confidence strips purl.
        medium = sa.adapt("generic", dict(base, confidence="medium"), {})[0]
        self.assertNotIn("purl", medium)

        # High confidence keeps purl.
        verified = sa.adapt("generic", dict(base, confidence="high"), {})[0]
        self.assertEqual(verified["purl"], base["purl"])

        # Explicit ownership_verified flag keeps purl.
        flagged = sa.adapt("generic", dict(base, ownership_verified=True), {})[0]
        self.assertEqual(flagged["purl"], base["purl"])

    def test_flow_does_not_require_device_id(self):
        out = sa.adapt(
            "generic",
            {
                "kind": "flow",
                "src_ip": "198.51.100.10",
                "dest_ip": "10.20.30.40",
                "port": 443,
                "protocol": "tcp",
                "action": "ALLOWED",
                "sessions": 12,
                "observed_at": "2026-12-15T12:00:00Z",
            },
            {},
        )
        self.assertEqual(len(out), 1)
        rec = out[0]
        self.assertNotIn("device_id", rec)
        self.assertEqual(rec["action"], "allowed")
        self.assertEqual(rec["sessions"], 12)

    def test_incomplete_software_identity_allowed_for_gap_reporting(self):
        out = sa.adapt("generic", {"kind": "software", "device_id": "d1", "name": "MysteryAgent"}, {})
        self.assertEqual(out[0]["name"], "MysteryAgent")
        self.assertEqual(out[0]["type"], "binary")
        self.assertNotIn("version", out[0])
        self.assertNotIn("purl", out[0])
        self.assertNotIn("cpes", out[0])

        # Completely empty software evidence is rejected.
        with self.assertRaises(ValueError):
            sa.adapt("generic", {"kind": "software", "device_id": "d1"}, {})

    def test_timestamp_and_port_validation(self):
        # 7-digit fractional .NET ISO8601 normalizes to 6 fractional digits for Python 3.9 fromisoformat.
        out = sa.adapt(
            "generic",
            {"kind": "asset", "device_id": "d1", "observed_at": "2026-12-15T10:11:12.1234567Z"},
            {},
        )
        self.assertEqual(out[0]["observed_at"], "2026-12-15T10:11:12.123456Z")

        for bad_ts in ("not-a-timestamp", "2026-02-30T00:00:00Z", -10, 99999999999999, True):
            with self.assertRaises(ValueError, msg=repr(bad_ts)):
                sa.adapt("generic", {"kind": "asset", "device_id": "d1", "observed_at": bad_ts}, {})

        for bad_port in (0, -1, 65536, "abc", True):
            with self.assertRaises(ValueError, msg=repr(bad_port)):
                sa.adapt("generic", {"kind": "listener", "device_id": "d1", "port": bad_port}, {})


class TestVendorAndStandardProfiles(unittest.TestCase):
    def test_defender_software_csv_missing_cpe_and_machine_asset(self):
        # Defender CSV export with JSON-encoded DiskPaths and missing-CPE row.
        csv_payload = (
            "DeviceId,DeviceName,OSPlatform,OSVersion,OSArchitecture,SoftwareVendor,SoftwareName,SoftwareVersion,DiskPaths,CpeStatus,Timestamp\n"
            r'8f1a2b3c4d5e,win-wkst-01,Windows11,24H2,64-bit,7-zip,7-zip,23.01,"[""C:\\Program Files\\7-Zip\\7z.exe"",""C:\\Program Files\\7-Zip\\7zFM.exe""]",Present,2026-12-15T08:00:00.1234567Z' + "\n"
            '8f1a2b3c4d5e,win-wkst-01,Windows11,24H2,64-bit,InternalCorp,BillingHelper,,"",Missing,2026-12-15T08:00:00Z\n'
        )
        rows = sa.parse_payload(csv_payload, "csv")
        self.assertEqual(len(rows), 2)

        r0 = sa.adapt("defender", rows[0], {})[0]
        self.assertEqual(r0["kind"], "software")
        self.assertEqual(r0["device_id"], "8f1a2b3c4d5e")
        self.assertEqual(r0["hostname"], "win-wkst-01")
        self.assertEqual(r0["os_id"], "windows")
        self.assertEqual(r0["os_version_id"], "24H2")
        self.assertEqual(r0["architecture"], "amd64")
        self.assertEqual(r0["name"], "7-zip")
        self.assertEqual(r0["version"], "23.01")
        self.assertEqual(r0["type"], "binary")
        self.assertEqual(r0["path"], "C:\\Program Files\\7-Zip\\7z.exe")
        self.assertEqual(len(r0["locations"]), 2)
        self.assertNotIn("cpes", r0)

        # Missing-CPE complementary export row preserves gap honestly.
        r1 = sa.adapt("defender", rows[1], {})[0]
        self.assertEqual(r1["kind"], "software")
        self.assertEqual(r1["name"], "BillingHelper")
        self.assertNotIn("version", r1)
        self.assertNotIn("cpes", r1)
        self.assertTrue(r1["missing_cpe"])

        # Defender /api/machines asset row emits asset + local IP, ignoring NAT external IP.
        machine_row = {
            "id": "8f1a2b3c4d5e",
            "computerDnsName": "win-wkst-01.corp.local",
            "osPlatform": "Windows11",
            "osVersion": "24H2",
            "osProcessor": "x64",
            "aadDeviceId": "aad-1111-2222",
            "lastIpAddress": "10.10.1.25",
            "lastExternalIpAddress": "198.51.100.77",
            "lastSeen": "2026-12-15T08:05:00Z",
        }
        adapted = sa.adapt("defender", machine_row, {})
        self.assertEqual([r["kind"] for r in adapted], ["asset", "address"])
        self.assertEqual(adapted[0]["azure_ad_device_id"], "aad-1111-2222")
        self.assertEqual(adapted[1]["address"], "10.10.1.25")

        # Missing DeviceId rejected (never falls back to DeviceName).
        with self.assertRaises(ValueError):
            sa.adapt("defender", {"DeviceName": "win-wkst-01", "SoftwareName": "curl"}, {})

    def test_intune_appinv_and_managed_device(self):
        app_row = {
            "DeviceId": "intune-dev-001",
            "DeviceName": "LAPTOP-42",
            "ApplicationId": "app-guid-99",
            "ApplicationName": "Google Chrome",
            "ApplicationVersion": "131.0.6778.109",
            "ApplicationPublisher": "Google LLC",
            "Platform": "Windows",
            "OSVersion": "10.0.26100",
            "LastSyncDateTime": "2026-12-15T09:00:00Z",
        }
        rec = sa.adapt("intune", app_row, {})[0]
        self.assertEqual(rec["kind"], "software")
        self.assertEqual(rec["device_id"], "intune-dev-001")
        self.assertEqual(rec["installation_id"], "app-guid-99")
        self.assertEqual(rec["vendor"], "Google LLC")
        self.assertEqual(rec["type"], "binary")
        self.assertNotIn("path", rec)
        self.assertNotIn("purl", rec)

        dev_row = {
            "id": "intune-dev-001",
            "deviceName": "LAPTOP-42",
            "azureADDeviceId": "aad-999",
            "serialNumber": "SN-XYZ-123",
            "operatingSystem": "Windows",
            "osVersion": "10.0.26100",
            "manufacturer": "Lenovo",
            "model": "ThinkPad X1",
            "lastSyncDateTime": "2026-12-15T09:00:00Z",
        }
        asset = sa.adapt("intune", dev_row, {})[0]
        self.assertEqual(asset["kind"], "asset")
        self.assertEqual(asset["product_serial"], "SN-XYZ-123")
        self.assertEqual(asset["system_vendor"], "Lenovo")

    def test_sccm_software_patch_and_system(self):
        sw_row = {
            "ResourceID": "16777220",
            "SMS_Unique_Identifier0": "GUID:A1B2C3D4-E5F6-4789-ABCD-0123456789AB",
            "Netbios_Name0": "SQL-PROD-01",
            "ProductName0": "Microsoft ODBC Driver 17 for SQL Server",
            "ProductVersion0": "17.10.6.1",
            "Publisher0": "Microsoft Corporation",
            "InstalledLocation0": "C:\\Program Files\\Microsoft SQL Server\\Client SDK\\",
            "SoftwareCode0": "{7F9D2B01-1234-4567-89AB-CDEF01234567}",
            "SoftwarePropertiesHash0": "hash-abc",
            "Operating_System_Name_and0": "Windows Server 2022",
            "SystemType0": "x64-based PC",
            "TimeStamp": "2026-12-15 07:30:00",
        }
        sw = sa.adapt("sccm", sw_row, {})[0]
        self.assertEqual(sw["kind"], "software")
        self.assertEqual(sw["device_id"], "GUID:A1B2C3D4-E5F6-4789-ABCD-0123456789AB")
        self.assertEqual(sw["sccm_resource_id"], "16777220")
        self.assertEqual(sw["installation_id"], "{7F9D2B01-1234-4567-89AB-CDEF01234567}")
        self.assertEqual(sw["architecture"], "amd64")
        self.assertEqual(sw["observed_at"], "2026-12-15T07:30:00Z")

        patch_row = {
            "ResourceID": "16777220",
            "Netbios_Name0": "SQL-PROD-01",
            "HotFixID0": "KB5048654",
            "Description0": "Security Update",
            "InstalledOn0": "2026-12-10",
        }
        patch = sa.adapt("sccm", patch_row, {})[0]
        self.assertEqual(patch["kind"], "patch")
        self.assertEqual(patch["device_id"], "16777220")
        self.assertEqual(patch["patch_id"], "KB5048654")

    def test_crowdstrike_discover_applications_and_hosts(self):
        payload = json.dumps(
            {
                "meta": {"pagination": {"offset": 1, "limit": 100, "total": 1}},
                "resources": [
                    {
                        "id": "cs-app-inst-77",
                        "name": "OpenSSL",
                        "version": "3.0.14",
                        "vendor": "OpenSSL Software Foundation",
                        "installation_paths": ["C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"],
                        "architectures": ["x86_64"],
                        "last_updated_timestamp": "2026-12-15T06:00:00Z",
                        "host": {
                            "id": "discover-host-11",
                            "aid": "falcon-aid-abcdef012345",
                            "hostname": "APP-WIN-02",
                            "platform_name": "Windows",
                            "os_version": "Windows Server 2022",
                        },
                    }
                ],
                "errors": [],
            }
        )
        rows = sa.parse_payload(payload, "json")
        sw = sa.adapt("crowdstrike", rows[0], {})[0]
        self.assertEqual(sw["kind"], "software")
        self.assertEqual(sw["device_id"], "falcon-aid-abcdef012345")
        self.assertEqual(sw["discover_host_id"], "discover-host-11")
        self.assertEqual(sw["installation_id"], "cs-app-inst-77")
        self.assertEqual(sw["path"], "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe")
        self.assertEqual(sw["architecture"], "amd64")

        host_row = {
            "id": "discover-host-11",
            "aid": "falcon-aid-abcdef012345",
            "hostname": "APP-WIN-02",
            "platform_name": "Windows",
            "os_version": "Windows Server 2022",
            "serial_number": "VMware-42-11",
            "last_seen_timestamp": "2026-12-15T06:00:00Z",
            "network_interfaces": [
                {"local_ip": "10.0.5.12", "mac_address": "00:50:56:aa:bb:cc", "interface_alias": "Ethernet0"}
            ],
        }
        adapted = sa.adapt("crowdstrike", host_row, {})
        self.assertEqual([r["kind"] for r in adapted], ["asset", "address"])
        self.assertEqual(adapted[1]["mac"], "00:50:56:aa:bb:cc")

    def test_tanium_software_asset_and_listener(self):
        csv_text = (
            "Computer ID,Computer Name,Name,Version,Vendor,Install Path,OS Platform\n"
            "445566,lnx-web-03,nginx,1.26.2,F5,/usr/sbin/nginx,Linux\n"
        )
        rows = sa.parse_payload(csv_text, "csv")
        sw = sa.adapt("tanium", rows[0], {})[0]
        self.assertEqual(sw["kind"], "software")
        self.assertEqual(sw["device_id"], "445566")
        self.assertEqual(sw["path"], "/usr/sbin/nginx")

        port_row = {
            "Computer ID": "445566",
            "Computer Name": "lnx-web-03",
            "Local Port": "443",
            "Protocol": "TCP",
            "Local Address": "0.0.0.0",
            "Process Path": "/usr/sbin/nginx",
        }
        lst = sa.adapt("tanium", port_row, {})[0]
        self.assertEqual(lst["kind"], "listener")
        self.assertEqual(lst["port"], 443)
        self.assertNotIn("purl", lst)

    def test_servicenow_sam_and_cmdb_computer(self):
        sam_row = {
            "sys_id": "aaaa1111bbbb2222cccc3333dddd4444",
            "installed_on": {
                "value": "9c573169c611228700193229fff72400",
                "display_value": "web-prod-01",
            },
            "display_name": "Apache Tomcat 9.0",
            "version": "9.0.95",
            "publisher": {"value": "pub-id", "display_value": "Apache Software Foundation"},
            "install_directory": "/opt/tomcat",
            "sys_updated_on": "2026-12-15 11:20:00",
        }
        sw = sa.adapt("servicenow", sam_row, {})[0]
        self.assertEqual(sw["kind"], "software")
        self.assertEqual(sw["device_id"], "9c573169c611228700193229fff72400")
        self.assertEqual(sw["hostname"], "web-prod-01")
        self.assertEqual(sw["vendor"], "Apache Software Foundation")
        self.assertEqual(sw["observed_at"], "2026-12-15T11:20:00Z")

        # Display-value-only installed_on with empty value must fail.
        with self.assertRaises(ValueError):
            sa.adapt(
                "servicenow",
                {"sys_id": "rec-1", "installed_on": {"value": "", "display_value": "web-prod-01"}, "display_name": "Foo"},
                {},
            )

        ci_row = {
            "sys_id": "9c573169c611228700193229fff72400",
            "name": "web-prod-01",
            "fqdn": "web-prod-01.corp.example",
            "ip_address": "10.50.1.10",
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "os": "Linux Red Hat",
            "os_version": "9.4",
            "serial_number": "SN-998877",
        }
        ci_out = sa.adapt("servicenow", ci_row, {})
        self.assertEqual([r["kind"] for r in ci_out], ["asset", "address"])
        self.assertEqual(ci_out[0]["os_id"], "rhel")

    def test_tenable_external_findings_and_assets(self):
        vuln_row = {
            "finding_id": "fnd-888",
            "asset": {
                "uuid": "tenable-asset-uuid-01",
                "hostname": "db-01",
                "operating_system": ["Ubuntu 24.04"],
            },
            "plugin": {
                "id": 195001,
                "name": "OpenSSL Multiple Vulnerabilities",
                "cve": ["CVE-2024-5535", "CVE-2024-4741"],
                "cvss3_base_score": 7.5,
                "cpe": ["cpe:/a:openssl:openssl"],
            },
            "port": {"port": 443, "protocol": "TCP"},
            "severity": "HIGH",
            "state": "OPEN",
            "first_found": "2026-12-01T00:00:00Z",
            "last_found": "2026-12-15T05:00:00Z",
        }
        findings = sa.adapt("tenable", vuln_row, {})
        self.assertEqual(len(findings), 2)
        self.assertEqual([f["kind"] for f in findings], ["external_finding", "external_finding"])
        self.assertEqual([f["advisory_id"] for f in findings], ["CVE-2024-5535", "CVE-2024-4741"])
        self.assertEqual(findings[0]["finding_id"], "fnd-888")
        self.assertEqual(findings[0]["scanner"], "tenable")
        self.assertEqual(findings[0]["status"], "open")

        # Missing asset.uuid must fail even when hostname/ipv4 present.
        with self.assertRaises(ValueError):
            sa.adapt("tenable", {"asset": {"hostname": "db-01", "ipv4": "10.0.0.1"}, "plugin": {"id": 100, "name": "Test"}}, {})

    def test_qualys_keeps_external_findings_separate_from_software(self):
        # Nested Qualys CSAM + VMDR host payload.
        qualys_doc = {
            "AGENT_ID": "qualys-agent-777",
            "DNS": "app-09.corp.example",
            "IP": "10.30.40.50",
            "OS": "Ubuntu 24.04 LTS",
            "LAST_SCAN_DATETIME": "2026-12-15T04:00:00Z",
            "softwareList": [
                {"name": "nginx", "version": "1.24.0", "publisher": "Nginx Inc.", "installPath": "/usr/sbin/nginx"}
            ],
            "DETECTION_LIST": {
                "DETECTION": [
                    {
                        "UNIQUE_VULN_ID": "99887766",
                        "QID": "379123",
                        "TITLE": "OpenSSL Denial of Service",
                        "STATUS": "Active",
                        "SEVERITY": "4",
                        "CVE": "CVE-2024-5535",
                        "PORT": "443",
                        "PROTOCOL": "tcp",
                        "LAST_FOUND_DATETIME": "2026-12-15T04:00:00Z",
                    }
                ]
            },
        }
        records = sa.adapt("qualys", qualys_doc, {})
        kinds = [r["kind"] for r in records]
        self.assertEqual(kinds, ["asset", "address", "software", "external_finding"])
        sw = records[2]
        ef = records[3]
        self.assertEqual(sw["name"], "nginx")
        self.assertEqual(ef["advisory_id"], "CVE-2024-5535")
        self.assertEqual(ef["finding_id"], "99887766")
        self.assertEqual(ef["status"], "open")
        self.assertEqual(ef["scanner"], "qualys")

    def test_osquery_packages_removals_and_listeners(self):
        # RPM package with epoch + release.
        rpm_event = {
            "name": "pack_inventory_rpm_packages",
            "hostIdentifier": "osq-host-uuid-01",
            "unixTime": 1734280000,
            "action": "removed",
            "decorations": {"hostname": "rhel-01", "platform": "rhel", "os_version": "9.4"},
            "columns": {
                "name": "openssl-libs",
                "epoch": "1",
                "version": "3.0.7",
                "release": "27.el9",
                "arch": "x86_64",
                "vendor": "Red Hat, Inc.",
                "source_rpm": "openssl-3.0.7-27.el9.src.rpm",
            },
        }
        rpm = sa.adapt("osquery", rpm_event, {})[0]
        self.assertEqual(rpm["kind"], "software")
        self.assertEqual(rpm["type"], "rpm")
        self.assertEqual(rpm["version"], "1:3.0.7-27.el9")
        self.assertEqual(rpm["operation"], "remove")
        self.assertEqual(rpm["architecture"], "amd64")

        # Listening port with IANA numeric protocol 6 -> tcp, never sets purl.
        port_event = {
            "name": "listening_ports",
            "hostIdentifier": "osq-host-uuid-01",
            "unixTime": 1734280005,
            "action": "added",
            "columns": {"port": "22", "protocol": "6", "address": "0.0.0.0", "path": "/usr/sbin/sshd", "pid": "1024"},
        }
        lst = sa.adapt("osquery", port_event, {})[0]
        self.assertEqual(lst["kind"], "listener")
        self.assertEqual(lst["protocol"], "tcp")
        self.assertEqual(lst["port"], 22)
        self.assertEqual(lst["bind_scope"], "wildcard")
        self.assertNotIn("purl", lst)

    def test_cyclonedx_sbom_with_and_without_device_id(self):
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {
                "timestamp": "2026-12-15T06:00:00Z",
                "component": {
                    "type": "device",
                    "bom-ref": "swinv:host",
                    "name": "web01",
                    "properties": [
                        {"name": "swinv:host:machine_id", "value": "c013918ec9405478620f509a7678f045"},
                        {"name": "swinv:host:os_id", "value": "ubuntu"},
                        {"name": "swinv:host:os_version_id", "value": "24.04"},
                        {"name": "swinv:host:architecture", "value": "amd64"},
                    ],
                },
            },
            "components": [
                {"type": "operating-system", "name": "ubuntu", "version": "24.04"},
                {
                    "type": "library",
                    "bom-ref": "pkg-1",
                    "name": "openssl",
                    "version": "3.0.13-0ubuntu3.4",
                    "purl": "pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4?arch=amd64&distro=ubuntu-24.04",
                    "cpe": "cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*",
                    "evidence": {"occurrences": [{"location": "/var/lib/dpkg/status"}]},
                    "properties": [{"name": "swinv:component:cpe", "value": "cpe:2.3:a:openssl:openssl:3.0.13-0ubuntu3.4:*:*:*:*:*:*:*"}],
                },
            ],
            "vulnerabilities": [
                {"id": "CVE-2024-5535", "bom-ref": "vex-1", "analysis": {"state": "exploitable"}}
            ],
        }
        docs = sa.parse_payload(json.dumps(sbom), "json")
        self.assertEqual(len(docs), 1)
        recs = sa.adapt("cyclonedx", docs[0], {})
        self.assertEqual([r["kind"] for r in recs], ["asset", "software", "external_finding"])
        sw = recs[1]
        self.assertEqual(sw["type"], "deb")
        self.assertEqual(sw["path"], "/var/lib/dpkg/status")
        self.assertEqual(len(sw["cpes"]), 2)

        # Standalone application SBOM without device_id fails unless mapping supplies it.
        app_sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"type": "application", "name": "billing-api"}},
            "components": [{"type": "library", "name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"}],
        }
        with self.assertRaises(ValueError):
            sa.adapt("cyclonedx", app_sbom, {})
        mapped = sa.adapt("cyclonedx", app_sbom, {"device_id": "=host-uuid-99", "root": "=/srv/billing"})
        self.assertEqual(mapped[0]["device_id"], "host-uuid-99")
        self.assertEqual(mapped[0]["type"], "python")
        self.assertEqual(mapped[0]["root"], "/srv/billing")

    def test_spdx_sbom_normalization_and_device_id_enforcement(self):
        spdx_doc = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "service-bom",
            "documentNamespace": "https://example.com/spdx/service-bom",
            "creationInfo": {"created": "2026-12-15T07:00:00Z"},
            "documentDescribes": ["SPDXRef-Root"],
            "packages": [
                {"SPDXID": "SPDXRef-Root", "name": "service-bom", "versionInfo": "NOASSERTION"},
                {
                    "SPDXID": "SPDXRef-Pkg-lodash",
                    "name": "lodash",
                    "versionInfo": "4.17.21",
                    "supplier": "Organization: OpenJS Foundation",
                    "externalRefs": [
                        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.21"},
                        {"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*"},
                    ],
                },
                {
                    "SPDXID": "SPDXRef-Pkg-unknown",
                    "name": "custom-helper",
                    "versionInfo": "NOASSERTION",
                    "supplier": "NOASSERTION",
                },
            ],
        }
        docs = sa.parse_payload(json.dumps(spdx_doc), "json")
        # Must fail when no durable device_id is supplied.
        with self.assertRaises(ValueError):
            sa.adapt("spdx", docs[0], {})

        recs = sa.adapt("spdx", docs[0], {"device_id": "=node-uuid-55"})
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0]["type"], "npm")
        self.assertEqual(recs[0]["vendor"], "OpenJS Foundation")
        self.assertEqual(recs[0]["cpes"], ["cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*"])
        self.assertEqual(recs[1]["name"], "custom-helper")
        self.assertEqual(recs[1]["type"], "binary")
        self.assertNotIn("version", recs[1])
        self.assertNotIn("vendor", recs[1])

    def test_cim_inventory_ports_network_and_vulnerabilities(self):
        # CIM Inventory refuses dest-only row without durable ID.
        with self.assertRaises(ValueError):
            sa.adapt("cim_inventory", {"All_Inventory.dest": "srv-01", "All_Inventory.OS.os": "Ubuntu"}, {})

        inv_row = {
            "All_Inventory.dvc_id": "cmdb-uuid-01",
            "All_Inventory.dest": "srv-01",
            "All_Inventory.OS.os": "Ubuntu 24.04",
            "All_Inventory.OS.os_release": "24.04",
            "All_Inventory.Network.ip": "10.1.2.3",
            "_time": "1734280100",
        }
        inv_out = sa.adapt("cim_inventory", inv_row, {})
        self.assertEqual([r["kind"] for r in inv_out], ["asset", "address"])
        self.assertEqual(inv_out[0]["observed_at"], 1734280100)

        # CIM Ports refuses ESTABLISHED connection and never emits purl.
        with self.assertRaises(ValueError):
            sa.adapt("cim_ports", {"dvc_id": "cmdb-uuid-01", "Ports.dest_port": 443, "Ports.state": "ESTABLISHED"}, {})
        port_out = sa.adapt(
            "cim_ports",
            {
                "Ports.dvc_id": "cmdb-uuid-01",
                "Ports.dest": "srv-01",
                "Ports.dest_port": "8443",
                "Ports.transport": "TCP",
                "Ports.dest_ip": "10.1.2.3",
                "Ports.process_path": "/usr/bin/java",
                "Ports.state": "LISTENING",
            },
            {},
        )[0]
        self.assertEqual(port_out["kind"], "listener")
        self.assertEqual(port_out["bind_scope"], "specific")
        self.assertNotIn("purl", port_out)

        # CIM Network Traffic works without device_id and rejects hostnames as IPs.
        flow_out = sa.adapt(
            "cim_network",
            {
                "All_Traffic.src": "203.0.113.5",
                "All_Traffic.dest": "10.1.2.3",
                "All_Traffic.dest_port": "443",
                "All_Traffic.transport": "tcp",
                "All_Traffic.action": "allowed",
                "All_Traffic.sessions": "42",
                "_time": 1734280200,
            },
            {},
        )[0]
        self.assertEqual(flow_out["kind"], "flow")
        self.assertNotIn("device_id", flow_out)
        self.assertEqual(flow_out["sessions"], 42)
        with self.assertRaises(ValueError):
            sa.adapt("cim_network", {"All_Traffic.src": "bad-host", "All_Traffic.dest": "10.1.2.3", "All_Traffic.dest_port": 80, "All_Traffic.transport": "tcp"}, {})

        # CIM Vulnerabilities emits separate external_finding per CVE.
        vuln_out = sa.adapt(
            "cim_vulnerabilities",
            {
                "Vulnerabilities.dvc_id": "cmdb-uuid-01",
                "Vulnerabilities.dest": "srv-01",
                "Vulnerabilities.cve": ["CVE-2024-0001", "CVE-2024-0002"],
                "Vulnerabilities.signature_id": "SIG-900",
                "Vulnerabilities.signature": "OpenSSH Issue",
                "Vulnerabilities.status": "open",
                "Vulnerabilities.vendor_product": "Rapid7 InsightVM",
            },
            {},
        )
        self.assertEqual(len(vuln_out), 2)
        self.assertEqual([v["kind"] for v in vuln_out], ["external_finding", "external_finding"])
        self.assertEqual(vuln_out[0]["scanner"], "Rapid7 InsightVM")

    def test_swinv_ndjson_csv_and_full_json_report(self):
        ndjson_lines = "\n".join(
            [
                json.dumps(
                    {
                        "record_type": "heartbeat",
                        "hostname": "linux-host-01",
                        "digest": "sha256:abc",
                        "n_components": 120,
                        "scanned_at": "2026-08-23T06:40:19Z",
                        "machine_id": "c013918ec9405478620f509a7678f045",
                        "os_id": "ubuntu",
                        "os_version_id": "26.04",
                        "architecture": "amd64",
                    }
                ),
                json.dumps(
                    {
                        "hostname": "linux-host-01",
                        "machine_id": "c013918ec9405478620f509a7678f045",
                        "os_id": "ubuntu",
                        "os_version_id": "26.04",
                        "architecture": "amd64",
                        "scanned_at": "2026-08-23T06:40:19Z",
                        "name": "openssl",
                        "version": "3.0.13-0ubuntu3.4",
                        "type": "deb",
                        "purl": "pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4?arch=amd64&distro=ubuntu-26.04",
                        "locations": ["/var/lib/dpkg/status"],
                        "root": "/",
                        "change": "removed",
                    }
                ),
                json.dumps(
                    {
                        "record_type": "exposure",
                        "hostname": "linux-host-01",
                        "scanned_at": "2026-08-23T06:40:19Z",
                        "address": "0.0.0.0",
                        "port": 22,
                        "protocol": "tcp",
                        "bind_scope": "wildcard",
                        "purl": "pkg:deb/ubuntu/openssh-server@1%3A10.2p1",
                        "executable": "/usr/sbin/sshd",
                        "confidence": "high",
                    }
                ),
                json.dumps(
                    {
                        "record_type": "exposure",
                        "hostname": "linux-host-01",
                        "scanned_at": "2026-08-23T06:40:19Z",
                        "address": "127.0.0.1",
                        "port": 8080,
                        "protocol": "tcp",
                        "bind_scope": "loopback",
                        "purl": "pkg:generic/unverified@1.0",
                        "executable": "/opt/app/server",
                        "confidence": "medium",
                    }
                ),
                json.dumps(
                    {
                        "record_type": "container",
                        "hostname": "linux-host-01",
                        "scanned_at": "2026-08-23T06:40:19Z",
                        "container_id": "28dc64ac750e",
                        "container_name": "redis-1",
                        "runtime": "docker",
                        "state": "running",
                        "image_ref": "redis:7-alpine",
                        "endpoints": ["6379/tcp"],
                    }
                ),
                json.dumps(
                    {
                        "record_type": "link",
                        "hostname": "linux-host-01",
                        "scanned_at": "2026-08-23T06:40:19Z",
                        "executable": "/usr/sbin/sshd",
                        "soname": "libcrypto.so.3",
                        "listening": True,
                        "root": "/",
                    }
                ),
                json.dumps(
                    {
                        "record_type": "config",
                        "hostname": "linux-host-01",
                        "scanned_at": "2026-08-23T06:40:19Z",
                        "kind": "autorun",
                        "name": "SecurityHealth",
                        "path": "HKLM\\Run",
                        "root": "/",
                    }
                ),
            ]
        )
        rows = sa.parse_payload(ndjson_lines, "ndjson")
        hb = sa.adapt("swinv", rows[0], {})[0]
        self.assertEqual(hb["kind"], "heartbeat")
        self.assertEqual(hb["device_id"], "c013918ec9405478620f509a7678f045")

        comp = sa.adapt("swinv", rows[1], {})[0]
        self.assertEqual(comp["kind"], "software")
        self.assertEqual(comp["operation"], "remove")
        self.assertEqual(comp["path"], "/var/lib/dpkg/status")

        # Exposure without machine_id fails unless caller supplies device_id mapping.
        with self.assertRaises(ValueError):
            sa.adapt("swinv", rows[2], {})

        dev_map = {"device_id": "=c013918ec9405478620f509a7678f045"}
        exp_high = sa.adapt("swinv", rows[2], dev_map)[0]
        self.assertEqual(exp_high["kind"], "listener")
        self.assertEqual(exp_high["purl"], "pkg:deb/ubuntu/openssh-server@1%3A10.2p1")

        # Medium confidence exposure strips purl.
        exp_med = sa.adapt("swinv", rows[3], dev_map)[0]
        self.assertEqual(exp_med["kind"], "listener")
        self.assertNotIn("purl", exp_med)

        cont = sa.adapt("swinv", rows[4], dev_map)[0]
        self.assertEqual(cont["kind"], "container")
        self.assertEqual(cont["endpoints"], ["6379/tcp"])

        lib = sa.adapt("swinv", rows[5], dev_map)[0]
        self.assertEqual(lib["kind"], "library")
        self.assertEqual(lib["soname"], "libcrypto.so.3")

        cfg = sa.adapt("swinv", rows[6], dev_map)[0]
        self.assertEqual(cfg["kind"], "config")
        self.assertEqual(cfg["config_kind"], "autorun")

        # swinv CSV with semicolon-joined multi-valued columns.
        swinv_csv = (
            "hostname,machine_id,os_id,os_version_id,architecture,scanned_at,name,version,type,language,purl,cpes,licenses,locations,found_by,sha256,change\n"
            "web01,0123456789abcdef0123456789abcdef,debian,12,amd64,2026-08-23T06:40:19Z,openssl,3.0.11-1~deb12u2,deb,,pkg:deb/debian/openssl@3.0.11-1~deb12u2,cpe:2.3:a:openssl:openssl:3.0.11:*:*:*:*:*:*:*;cpe:2.3:a:openssl:openssl:3.0.11-1:*:*:*:*:*:*:*,Apache-2.0,/var/lib/dpkg/status;/usr/bin/openssl,dpkg-db-cataloger,,\n"
        )
        csv_rows = sa.parse_payload(swinv_csv, "csv")
        csv_rec = sa.adapt("swinv", csv_rows[0], {})[0]
        self.assertEqual(len(csv_rec["cpes"]), 2)
        self.assertEqual(csv_rec["path"], "/var/lib/dpkg/status")
        self.assertEqual(len(csv_rec["locations"]), 2)

        # Full swinv JSON report.
        report = {
            "tool": {"name": "swinv", "version": "0.9.5"},
            "host": {
                "hostname": "web01",
                "machine_id": "0123456789abcdef0123456789abcdef",
                "os_id": "debian",
                "os_version_id": "12",
                "architecture": "amd64",
                "ipv4": ["10.0.1.20"],
            },
            "scan": {"started_at": "2026-08-23T06:40:19Z", "incomplete": False},
            "components": [
                {"name": "openssl", "version": "3.0.11-1~deb12u2", "type": "deb", "locations": ["/var/lib/dpkg/status"]}
            ],
            "exposure": [
                {
                    "address": "0.0.0.0",
                    "port": 443,
                    "protocol": "tcp",
                    "bind_scope": "wildcard",
                    "executable": "/usr/sbin/nginx",
                    "confidence": "high",
                    "components": ["pkg:deb/debian/nginx@1.22.1-9"],
                }
            ],
            "containers": [],
        }
        parsed_report = sa.parse_payload(json.dumps(report), "json")
        recs = sa.adapt("swinv", parsed_report[0], {})
        self.assertEqual([r["kind"] for r in recs], ["asset", "address", "software", "listener"])
        self.assertEqual(recs[3]["purl"], "pkg:deb/debian/nginx@1.22.1-9")

    def test_all_eleven_canonical_kinds_via_generic(self):
        samples = [
            {"kind": "asset", "device_id": "d1", "hostname": "h1", "machine_id": "m1", "os_id": "ubuntu", "os_version_id": "24.04", "architecture": "x86_64"},
            {"kind": "software", "device_id": "d1", "name": "curl", "version": "8.7.1", "type": "deb", "cpes": "cpe:2.3:a:haxx:curl:8.7.1:*:*:*:*:*:*:*"},
            {"kind": "listener", "device_id": "d1", "port": 80, "protocol": "tcp", "address": "0.0.0.0", "executable": "/usr/sbin/nginx"},
            {"kind": "address", "device_id": "d1", "address": "10.0.0.5/24", "interface": "eth0"},
            {"kind": "container", "device_id": "d1", "container_id": "c123", "container_name": "api", "image_ref": "api:1.0"},
            {"kind": "library", "device_id": "d1", "executable": "/usr/sbin/sshd", "soname": "libssl.so.3"},
            {"kind": "patch", "device_id": "d1", "patch_id": "KB5048654", "status": "installed"},
            {"kind": "config", "device_id": "d1", "config_kind": "autorun", "name": "Updater", "path": "/etc/cron.d/updater"},
            {"kind": "flow", "src_ip": "198.51.100.1", "dest_ip": "10.0.0.5", "port": 443, "protocol": "tcp", "action": "allowed", "sessions": 3},
            {"kind": "external_finding", "device_id": "d1", "advisory_id": "CVE-2024-5535", "finding_id": "f-1", "name": "OpenSSL DoS", "status": "open"},
            {"kind": "heartbeat", "device_id": "d1", "digest": "sha256:1234", "n_components": 50},
        ]
        seen_kinds = set()
        for sample in samples:
            out = sa.adapt("generic", sample, {})
            self.assertEqual(len(out), 1)
            seen_kinds.add(out[0]["kind"])
        self.assertEqual(seen_kinds, set(sa.CANONICAL_KINDS))

    def test_additional_vendor_variants_and_mapping_overrides(self):
        # Defender TVM vulnerability -> external_finding and Defender mapping override.
        def_vuln = {
            "id": "tvm-1",
            "custom_dev": "dev-override-1",
            "DeviceName": "srv-win-09",
            "CveId": "CVE-2024-38077",
            "SoftwareVendor": "microsoft",
            "SoftwareName": "windows_server_2022",
            "VulnerabilitySeverityLevel": "Critical",
            "Timestamp": "2026-12-15T10:00:00Z",
        }
        fv = sa.adapt("defender", def_vuln, {"device_id": "custom_dev"})[0]
        self.assertEqual(fv["kind"], "external_finding")
        self.assertEqual(fv["device_id"], "dev-override-1")
        self.assertEqual(fv["advisory_id"], "CVE-2024-38077")

        # Intune MSIX app and missing DeviceId rejection.
        msix = sa.adapt(
            "intune",
            {"DeviceId": "int-1", "ApplicationName": "CompanyPortal", "ApplicationVersion": "11.2.1", "ApplicationType": "MSIX"},
            {},
        )[0]
        self.assertEqual(msix["type"], "msix")
        with self.assertRaises(ValueError):
            sa.adapt("intune", {"DeviceName": "LAPTOP-1", "ApplicationName": "Chrome"}, {})

        # SCCM v_R_System with multiple IPs.
        sys_out = sa.adapt(
            "sccm",
            {
                "ResourceID": "1001",
                "Netbios_Name0": "WEB01",
                "Full_Domain_Name0": "corp.local",
                "SMBIOS_GUID0": "11111111-2222-3333-4444-555555555555",
                "IP_Addresses0": "10.0.1.10;10.0.1.11",
            },
            {},
        )
        self.assertEqual([r["kind"] for r in sys_out], ["asset", "address", "address"])
        self.assertEqual(sys_out[0]["fqdn"], "WEB01.corp.local")

        # Tanium nested Asset JSON and Patch.
        tan_nested = sa.adapt(
            "tanium",
            {
                "computer_id": "tan-55",
                "computer_name": "app-1",
                "ip_addresses": ["10.2.3.4"],
                "installed_applications": [{"name": "Java 17", "version": "17.0.12", "vendor": "Eclipse"}],
            },
            {},
        )
        self.assertEqual([r["kind"] for r in tan_nested], ["asset", "address", "software"])
        tan_patch = sa.adapt("tanium", {"Computer ID": "tan-55", "Patch ID": "KB5049999", "Status": "Installed"}, {})[0]
        self.assertEqual(tan_patch["kind"], "patch")

        # Tenable /assets/export and non-CVE plugin finding.
        ten_asset = sa.adapt(
            "tenable",
            {
                "id": "ten-asset-9",
                "hostnames": ["edge-01"],
                "ipv4s": ["10.9.9.1"],
                "ipv6s": ["2001:db8::9"],
                "installed_software": ["cpe:/a:apache:http_server:2.4.58"],
            },
            {},
        )
        self.assertEqual([r["kind"] for r in ten_asset], ["asset", "address", "address", "software"])
        self.assertEqual(ten_asset[3]["cpes"], ["cpe:/a:apache:http_server:2.4.58"])
        self.assertEqual(ten_asset[3]["vendor"], "apache")
        self.assertEqual(ten_asset[3]["name"], "http_server")
        self.assertEqual(ten_asset[3]["version"], "2.4.58")

        ten_nocve = sa.adapt(
            "tenable",
            {"asset": {"uuid": "ten-asset-9"}, "plugin": {"id": 10180, "name": "Ping Host"}, "state": "OPEN"},
            {},
        )[0]
        self.assertEqual(ten_nocve["kind"], "external_finding")
        self.assertNotIn("advisory_id", ten_nocve)
        self.assertEqual(ten_nocve["finding_id"], "plugin:10180")

        # Qualys nested JSON wrapper via parse_payload + adapt.
        qualys_wrapped = json.dumps(
            {
                "HOST_LIST_VM_DETECTION_OUTPUT": {
                    "RESPONSE": {
                        "HOST_LIST": {
                            "HOST": [
                                {
                                    "ID": "5001",
                                    "IP": "10.8.8.8",
                                    "DNS": "db-02.corp.local",
                                    "DETECTION_LIST": {
                                        "DETECTION": {
                                            "UNIQUE_VULN_ID": "uv-1",
                                            "QID": "86000",
                                            "TITLE": "SSL Weak Cipher",
                                            "STATUS": "Re-Opened",
                                        }
                                    },
                                }
                            ]
                        }
                    }
                }
            }
        )
        q_rows = sa.parse_payload(qualys_wrapped, "json")
        q_out = sa.adapt("qualys", q_rows[0], {})
        self.assertEqual([r["kind"] for r in q_out], ["asset", "address", "external_finding"])
        self.assertEqual(q_out[2]["status"], "reopened")

        # osquery additional tables (deb, programs, addresses, patches, containers, memory_map, system_info).
        osq_cases = [
            ({"name": "deb_packages", "hostIdentifier": "h1", "columns": {"name": "bash", "version": "5.2", "source": "bash"}}, "software", "deb"),
            ({"name": "programs", "hostIdentifier": "h1", "columns": {"name": "7-Zip", "version": "23.01", "publisher": "Igor Pavlov", "identifying_number": "{GUID}"}}, "software", "binary"),
            ({"name": "interface_addresses", "hostIdentifier": "h1", "columns": {"interface": "eth0", "address": "10.0.0.2"}}, "address", None),
            ({"name": "patches", "hostIdentifier": "h1", "columns": {"hotfix_id": "KB5048654", "description": "Update"}}, "patch", None),
            ({"name": "docker_containers", "hostIdentifier": "h1", "columns": {"id": "cid1", "name": "/web", "image": "nginx:1.27", "state": "running"}}, "container", None),
            ({"name": "process_memory_map", "hostIdentifier": "h1", "columns": {"pid": "42", "path": "/lib/x86_64-linux-gnu/libssl.so.3"}}, "library", None),
            ({"name": "system_info", "hostIdentifier": "h1", "columns": {"hardware_serial": "SER-1", "hardware_vendor": "Dell"}}, "asset", None),
        ]
        for ev, want_kind, want_type in osq_cases:
            res = sa.adapt("osquery", ev, {})[0]
            self.assertEqual(res["kind"], want_kind)
            if want_type:
                self.assertEqual(res["type"], want_type)

        # SPDX device_id recovered from annotations when mapping is empty.
        spdx_ann = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "annotations": [{"comment": "device_id=ann-host-42"}],
            "packages": [{"SPDXID": "SPDXRef-1", "name": "zlib", "versionInfo": "1.3.1"}],
        }
        spdx_rec = sa.adapt("spdx", spdx_ann, {})[0]
        self.assertEqual(spdx_rec["device_id"], "ann-host-42")

        # CIM Inventory software and updates sub-objects.
        cim_sw = sa.adapt(
            "cim_inventory",
            {"dvc_id": "d-1", "Installed_Software.name": "nginx", "Installed_Software.version": "1.26.2"},
            {},
        )[0]
        self.assertEqual(cim_sw["kind"], "software")
        cim_upd = sa.adapt(
            "cim_inventory",
            {"dvc_id": "d-1", "Installed_Updates.name": "KB5048654"},
            {},
        )[0]
        self.assertEqual(cim_upd["kind"], "patch")


if __name__ == "__main__":
    unittest.main()
