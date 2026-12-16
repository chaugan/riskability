#!/usr/bin/env python3
"""Comprehensive mocked HTTP and local-TLS tests for riskability.source_api.

Run directly with ``python3 tools/test_source_api.py`` or via unittest.
Makes zero external network or vendor requests.
"""

from __future__ import annotations

import base64
import copy
import gzip
import http.client
import http.server
import io
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app" / "riskability" / "bin"))

from riskability import source_adapters as sa  # noqa: E402
from riskability import source_api as api  # noqa: E402


# ---------------------------------------------------------------------------
# Mock HTTP transport helpers (zero external network calls)
# ---------------------------------------------------------------------------

class _FakeHTTPResponse:
    """In-memory file-like HTTP response compatible with urllib opener.open()."""

    def __init__(
        self,
        status: int,
        body: bytes,
        headers: Optional[List[Tuple[str, str]]] = None,
        *,
        incomplete_read: bool = False,
    ) -> None:
        self.status = status
        self._buf = io.BytesIO(body)
        self._incomplete_read = incomplete_read
        msg = Message()
        for k, v in (headers or []):
            msg.add_header(k, v)
        self.headers = msg

    def getcode(self) -> int:
        return self.status

    def read(self, amt: int = -1) -> bytes:
        if self._incomplete_read:
            raise http.client.IncompleteRead(b'{"partial": true')
        return self._buf.read(amt)

    def close(self) -> None:
        self._buf.close()

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False


class _MockOpener:
    """Records every request and dispatches to a handler callback."""

    def __init__(
        self,
        handler: Callable[[urllib.request.Request, float], Any],
    ) -> None:
        self._handler = handler
        self.requests: List[Dict[str, Any]] = []

    def open(self, req: urllib.request.Request, timeout: float = 30.0) -> Any:
        headers = {k.lower(): v for k, v in req.header_items()}
        self.requests.append(
            {
                "url": req.full_url,
                "method": req.get_method(),
                "headers": headers,
                "data": req.data,
                "timeout": timeout,
            }
        )
        result = self._handler(req, timeout)
        if isinstance(result, Exception):
            raise result
        if isinstance(result, _FakeHTTPResponse) and result.status >= 300:
            raise urllib.error.HTTPError(
                req.full_url,
                result.status,
                f"HTTP {result.status}",
                result.headers,
                io.BytesIO(result._buf.getvalue()),
            )
        return result


def _json_resp(
    payload: Any,
    *,
    status: int = 200,
    headers: Optional[List[Tuple[str, str]]] = None,
    content_type: str = "application/json",
    gzip_body: bool = False,
) -> _FakeHTTPResponse:
    raw = json.dumps(payload).encode("utf-8")
    hdrs: List[Tuple[str, str]] = [("Content-Type", content_type)]
    if gzip_body:
        raw = gzip.compress(raw)
        hdrs.append(("Content-Encoding", "gzip"))
    hdrs.append(("Content-Length", str(len(raw))))
    if headers:
        hdrs.extend(headers)
    return _FakeHTTPResponse(status, raw, hdrs)


def _base_cfg(**overrides: Any) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {
        "profile": "generic",
        "url": "https://api.example.com/v1/software",
        "auth_type": "none",
        "username": "",
        "token_url": "",
        "scope_oauth": "",
        "pagination": "auto",
        "records_path": "",
        "page_size": None,
        "cursor_field": "",
        "cursor_param": "",
        "offset_param": "",
        "page_param": "",
        "api_headers": {},
        "snapshot": False,
    }
    cfg.update(overrides)
    return cfg


# ---------------------------------------------------------------------------
# 1. Configuration validation tests
# ---------------------------------------------------------------------------

class TestValidateApi(unittest.TestCase):
    def test_valid_configs_for_all_supported_profiles_and_ignores_extra_source_keys(self):
        cases = [
            _base_cfg(
                profile="generic",
                url="https://inventory.example.com/api/v1/items",
                source_id="src-1",
                scope="corp",
                transport="api",
                priority=50,
                mapping={"name": "pkg"},
            ),
            _base_cfg(
                profile="defender",
                url="https://api.security.microsoft.com/api/machines/SoftwareInventoryByMachine",
                auth_type="oauth2",
                username="client-id",
                token_url="https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token",
                scope_oauth="https://api.security.microsoft.com/.default",
                page_size=5000,
                snapshot=True,
            ),
            _base_cfg(
                profile="intune",
                url="https://graph.microsoft.com/v1.0/deviceManagement/managedDevices",
                auth_type="oauth2",
                username="client-id",
                token_url="https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token",
                scope_oauth="https://graph.microsoft.com/.default",
                api_headers={"ConsistencyLevel": "eventual"},
            ),
            _base_cfg(
                profile="sccm",
                url="https://sccm01.corp.local/AdminService/wmi/SMS_G_System_INSTALLED_SOFTWARE",
                auth_type="basic",
                username="svc_riskability",
            ),
            _base_cfg(
                profile="servicenow",
                url="https://acme.service-now.com/api/now/table/cmdb_sam_sw_install?sysparm_display_value=all",
                auth_type="basic",
                username="svc_sn",
                page_size=1000,
                snapshot=True,
            ),
            _base_cfg(
                profile="crowdstrike",
                url="https://api.crowdstrike.com/discover/combined/applications/v1",
                auth_type="oauth2",
                username="cs-client-id",
                token_url="https://api.crowdstrike.com/oauth2/token",
                page_size=500,
            ),
            _base_cfg(
                profile="tanium",
                url="https://10.20.30.40/plugin/products/asset/v1/assets?viewId=2&minimumAssetId=1",
                auth_type="header",
                username="session",
                api_headers={"tanium_server": "10.20.30.40"},
                snapshot=True,
            ),
            _base_cfg(
                profile="tenable",
                url="https://cloud.tenable.com/assets",
                auth_type="tenable",
                username="access-key-abc",
            ),
            _base_cfg(
                profile="cyclonedx",
                url="https://dtrack.internal.example/api/v1/bom/cyclonedx/project/1234",
                auth_type="header",
                username="X-Api-Key",
                pagination="none",
            ),
            _base_cfg(
                profile="spdx",
                url="https://192.168.50.10:8443/sboms/host-1.spdx.json",
                auth_type="bearer",
                pagination="auto",
            ),
            _base_cfg(
                profile="swinv",
                url="https://[fd12:3456:789a::10]/swinv/latest.json",
                auth_type="bearer",
            ),
        ]
        for cfg in cases:
            with self.subTest(profile=cfg["profile"]):
                before = copy.deepcopy(cfg)
                self.assertIsNone(api.validate_api(cfg))
                self.assertEqual(cfg, before)

    def test_rejects_non_mapping_and_unsupported_profiles(self):
        with self.assertRaises(ValueError):
            api.validate_api("not-a-dict")  # type: ignore[arg-type]
        for bad_profile in (
            "",
            None,
            "unknown_vendor",
            "qualys",
            "osquery",
            "cim_inventory",
            "cim_ports",
            "cim_network",
            "cim_vulnerabilities",
        ):
            with self.subTest(profile=bad_profile), self.assertRaises(ValueError):
                api.validate_api(_base_cfg(profile=bad_profile))

    def test_rejects_unsafe_urls_and_blocked_hosts(self):
        bad_urls = [
            "",
            None,
            "http://api.example.com/v1/items",
            "file:///etc/passwd",
            "ftp://api.example.com/items.json",
            "https://user:pass@api.example.com/items",
            "https://user@api.example.com/items",
            "https://api.example.com/items#section",
            "https://api.example.com/items\r\nX-Inject: 1",
            "https://api.example.com/items with spaces",
            "https://127.0.0.1:8089/services/data",
            "https://127.0.1.1/api",
            "https://[::1]:8089/services",
            "https://[::ffff:127.0.0.1]/api",
            "https://localhost/api",
            "https://sub.localhost/api",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[fe80::1]/api",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://metadata.goog/computeMetadata/v1/",
            "https://0.0.0.0/api",
            "https://[::]/api",
            "https://224.0.0.1/api",
            "https://api.example.com:99999/api",
            "https://api.example.com/" + ("a" * 2100),
        ]
        for bad_url in bad_urls:
            with self.subTest(url=bad_url), self.assertRaises(ValueError):
                api.validate_api(_base_cfg(url=bad_url))

    def test_allows_internal_enterprise_https_hosts(self):
        good_urls = [
            "https://10.0.0.5/api/v1/assets",
            "https://172.16.42.9:8443/api/v1/assets",
            "https://192.168.100.25/api/v1/assets",
            "https://[fd00:1234::5]/api/v1/assets",
            "https://cmdb.corp.local/api/v1/assets",
            "https://sccm-prod-01.internal/AdminService/v1.0/Device",
        ]
        for u in good_urls:
            with self.subTest(url=u):
                self.assertIsNone(api.validate_api(_base_cfg(url=u)))

    def test_auth_type_validation_rules(self):
        # Unknown auth type.
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="ntlm"))

        # Basic requires username and forbids colon.
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="basic", username=""))
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="basic", username="user:bad"))

        # OAuth2 requires username + HTTPS token_url (with same host safety).
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="oauth2", username="", token_url="https://idp.example.com/token"))
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="oauth2", username="cid", token_url=""))
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="oauth2", username="cid", token_url="http://idp.example.com/token"))
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="oauth2", username="cid", token_url="https://169.254.169.254/token"))

        # token_url and scope_oauth forbidden outside oauth2.
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="bearer", token_url="https://idp.example.com/token"))
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="bearer", scope_oauth="read:all"))

        # header auth requires valid non-reserved header name.
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="header", username=""))
        for bad_hdr in ("Authorization", "Host", "Cookie", "X-ApiKeys", "X-Forwarded-For", "Bad Header", "X-Bad\r\n"):
            with self.subTest(header=bad_hdr), self.assertRaises(ValueError):
                api.validate_api(_base_cfg(auth_type="header", username=bad_hdr))

        # tenable requires username without ';' or whitespace.
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="tenable", username=""))
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="tenable", username="key;secretKey=evil"))
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(auth_type="tenable", username="key with space"))

    def test_reserved_and_malformed_api_headers_rejected(self):
        for bad_hdr in (
            "Host",
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Content-Length",
            "Transfer-Encoding",
            "Connection",
            "Accept-Encoding",
            "Content-Type",
            "User-Agent",
            "X-Forwarded-For",
            "X-ApiKeys",
            "X-Api-Key",
            "API-Key",
            "session",
            "X-Auth-Token",
            "PRIVATE-TOKEN",
        ):
            with self.subTest(header=bad_hdr), self.assertRaises(ValueError):
                api.validate_api(_base_cfg(api_headers={bad_hdr: "value"}))

        # Case-insensitive collision with custom auth header.
        with self.assertRaises(ValueError):
            api.validate_api(
                _base_cfg(
                    auth_type="header",
                    username="X-Custom-Token",
                    api_headers={"x-custom-token": "nonsecret"},
                )
            )
        # Duplicate case-insensitive header keys.
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(api_headers={"Accept": "application/json", "accept": "application/json"}))
        # CRLF header injection.
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(api_headers={"X-Tenant": "abc\r\nX-Evil: 1"}))
        # Non-dict api_headers.
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(api_headers=["Accept: application/json"]))

    def test_pagination_page_size_and_paths_validation(self):
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(pagination="graphql"))
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(pagination="cursor"))
        with self.assertRaises(ValueError):
            api.validate_api(_base_cfg(pagination="auto", cursor_field="meta.cursor"))
        for bad_ps in (0, -10, 10001, True, False, 12.5, "abc"):
            with self.subTest(page_size=bad_ps), self.assertRaises(ValueError):
                api.validate_api(_base_cfg(page_size=bad_ps))
        for bad_path in (".value", "value.", "a..b", "a." * 20 + "b", "bad\npath"):
            with self.subTest(records_path=bad_path), self.assertRaises(ValueError):
                api.validate_api(_base_cfg(records_path=bad_path))
        for bad_param in ("bad param", "a&b", "a=b", "a?b"):
            with self.subTest(param=bad_param), self.assertRaises(ValueError):
                api.validate_api(_base_cfg(offset_param=bad_param))
        # Single-document SBOM profiles reject multi-page pagination modes.
        for prof in ("cyclonedx", "spdx"):
            for mode in ("link", "offset", "page", "cursor"):
                with self.subTest(profile=prof, mode=mode), self.assertRaises(ValueError):
                    api.validate_api(_base_cfg(profile=prof, pagination=mode))

    def test_vendor_specific_fail_closed_url_checks_and_snapshot_start_checks(self):
        unsupported_urls = [
            ("defender", "https://api.security.microsoft.com/api/machines/SoftwareInventoryExport", False),
            ("defender", "https://api.security.microsoft.com/api/machines/SoftwareInventoryMissingCpeExport", False),
            ("intune", "https://graph.microsoft.com/beta/deviceManagement/reports/exportJobs", False),
            ("servicenow", "https://acme.service-now.com/api/now/table/cmdb_sam_sw_install?sysparm_display_value=true", False),
            ("crowdstrike", "https://api.crowdstrike.com/discover/queries/applications/v1", False),
            ("tanium", "https://tanium.corp.local/plugin/products/gateway/graphql", False),
            ("tenable", "https://cloud.tenable.com/vulns/export", False),
            ("tenable", "https://cloud.tenable.com/assets/export", False),
            ("tenable", "https://cloud.tenable.com/assets/v2/export", False),
            ("tenable", "https://cloud.tenable.com/assets/export/uuid-1/status", False),
            ("tenable", "https://cloud.tenable.com/assets/export/uuid-1/chunks/1", True),
        ]
        for prof, url, snap in unsupported_urls:
            with self.subTest(profile=prof, url=url, snapshot=snap), self.assertRaises(ValueError):
                api.validate_api(_base_cfg(profile=prof, url=url, snapshot=snap))

        # Single Tenable export chunk is permitted when snapshot=False.
        self.assertIsNone(
            api.validate_api(
                _base_cfg(
                    profile="tenable",
                    url="https://cloud.tenable.com/assets/export/uuid-1/chunks/1",
                    auth_type="tenable",
                    username="ak",
                    snapshot=False,
                )
            )
        )

        # Snapshot initial URL cannot start mid-offset / page > 1 / cursor.
        for bad_snap_url in (
            "https://api.example.com/items?offset=100",
            "https://api.example.com/items?page=2",
            "https://api.example.com/items?after=tok1",
            "https://api.example.com/items?$skiptoken=abc",
            "https://acme.service-now.com/api/now/table/cmdb_ci_computer?sysparm_offset=50",
        ):
            with self.subTest(url=bad_snap_url), self.assertRaises(ValueError):
                api.validate_api(_base_cfg(url=bad_snap_url, snapshot=True))

        # Tanium minimumAssetId=1 is valid start for snapshot, minimumAssetId=101 is not.
        self.assertIsNone(
            api.validate_api(
                _base_cfg(
                    profile="tanium",
                    url="https://tanium.corp.local/plugin/products/asset/v1/assets?minimumAssetId=1",
                    snapshot=True,
                )
            )
        )
        with self.assertRaises(ValueError):
            api.validate_api(
                _base_cfg(
                    profile="tanium",
                    url="https://tanium.corp.local/plugin/products/asset/v1/assets?minimumAssetId=101",
                    snapshot=True,
                )
            )


# ---------------------------------------------------------------------------
# 2. Authentication, OAuth2, and secret hygiene tests
# ---------------------------------------------------------------------------

class TestAuthenticationAndSecrets(unittest.TestCase):
    def _run_with_mock(self, cfg, secret, handler):
        opener = _MockOpener(handler)
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, secret)
        return rows, opener

    def test_all_static_auth_types(self):
        def ok_handler(req, timeout):
            return _json_resp([{"kind": "asset", "device_id": "d1"}])

        # none
        rows, opener = self._run_with_mock(_base_cfg(auth_type="none"), None, ok_handler)
        self.assertEqual(len(rows), 1)
        self.assertNotIn("authorization", opener.requests[0]["headers"])

        # bearer
        rows, opener = self._run_with_mock(_base_cfg(auth_type="bearer"), "tok-secret-99", ok_handler)
        self.assertEqual(opener.requests[0]["headers"]["authorization"], "Bearer tok-secret-99")

        # basic
        rows, opener = self._run_with_mock(
            _base_cfg(auth_type="basic", username="svc"), "pass-secret-77", ok_handler
        )
        expected_b64 = base64.b64encode(b"svc:pass-secret-77").decode("ascii")
        self.assertEqual(opener.requests[0]["headers"]["authorization"], f"Basic {expected_b64}")

        # header
        rows, opener = self._run_with_mock(
            _base_cfg(auth_type="header", username="X-Api-Key"), "hdr-secret-55", ok_handler
        )
        self.assertEqual(opener.requests[0]["headers"]["x-api-key"], "hdr-secret-55")

        # tenable
        rows, opener = self._run_with_mock(
            _base_cfg(profile="tenable", url="https://cloud.tenable.com/assets", auth_type="tenable", username="ak123"),
            "sk456",
            lambda req, t: _json_resp({"assets": [{"id": "a1"}], "total": 1}),
        )
        self.assertEqual(
            opener.requests[0]["headers"]["x-apikeys"],
            "accessKey=ak123; secretKey=sk456",
        )

    def test_oauth2_origin_isolation_200_and_201_and_refresh(self):
        token_calls = {"n": 0}

        def handler(req, timeout):
            if req.full_url == "https://idp.example.com/oauth2/token":
                token_calls["n"] += 1
                self.assertEqual(req.get_method(), "POST")
                # api_headers must NOT leak to token_url.
                hdrs = {k.lower(): v for k, v in req.header_items()}
                self.assertNotIn("x-custom-trace", hdrs)
                form = urllib.parse.parse_qs(req.data.decode("utf-8"))
                self.assertEqual(form["grant_type"], ["client_credentials"])
                self.assertEqual(form["client_id"], ["my-client"])
                self.assertEqual(form["client_secret"], ["super-client-secret"])
                self.assertEqual(form["scope"], ["https://api.example.com/.default"])
                return _json_resp(
                    {
                        "access_token": f"access-tok-{token_calls['n']}",
                        "token_type": "Bearer",
                        "expires_in": 10,
                    },
                    status=201,
                )
            # Data origin must NEVER receive client_secret.
            hdrs = {k.lower(): v for k, v in req.header_items()}
            self.assertNotIn("super-client-secret", json.dumps(hdrs))
            self.assertEqual(hdrs["x-custom-trace"], "trace-1")
            if "page=2" not in req.full_url:
                self.assertEqual(hdrs["authorization"], "Bearer access-tok-1")
                return _json_resp(
                    {
                        "items": [{"kind": "asset", "device_id": "d1"}],
                        "next_link": "https://api.example.com/v1/items?page=2",
                    }
                )
            self.assertEqual(hdrs["authorization"], "Bearer access-tok-2")
            return _json_resp({"items": [{"kind": "asset", "device_id": "d2"}]})

        # Simulate monotonic clock advancing past token expiry between page 1 and page 2.
        clock_ticks = iter([100.0, 100.0, 100.5, 101.0, 101.0, 101.0, 120.0, 120.0, 120.0, 120.5, 121.0, 121.0, 121.0])
        cfg = _base_cfg(
            url="https://api.example.com/v1/items",
            auth_type="oauth2",
            username="my-client",
            token_url="https://idp.example.com/oauth2/token",
            scope_oauth="https://api.example.com/.default",
            api_headers={"X-Custom-Trace": "trace-1"},
        )
        opener = _MockOpener(handler)
        with patch.object(api, "_build_opener", return_value=opener), patch.object(
            api, "_monotonic", side_effect=lambda: next(clock_ticks, 125.0)
        ):
            rows = api.fetch_api(cfg, "super-client-secret")
        self.assertEqual(len(rows), 2)
        self.assertEqual(token_calls["n"], 2)

    def test_secret_never_leaks_in_errors_and_bad_secrets_rejected(self):
        for auth_type, username in (
            ("bearer", ""),
            ("basic", "svc"),
            ("header", "X-Api-Key"),
            ("tenable", "ak1"),
            ("oauth2", "cid"),
        ):
            cfg = _base_cfg(
                auth_type=auth_type,
                username=username,
                token_url="https://idp.example.com/token" if auth_type == "oauth2" else "",
            )
            with self.assertRaises(ValueError):
                api.fetch_api(cfg, "")
            with self.assertRaises(ValueError):
                api.fetch_api(cfg, "secret\r\nX-Inject: 1")

        # Even if urllib error reason echoes a secret, fetch_api scrubs it.
        secret_val = "ULTRA_SECRET_TOKEN_XYZ987"
        opener = _MockOpener(
            lambda req, t: urllib.error.URLError(f"proxy refused {secret_val}")
        )
        with patch.object(api, "_build_opener", return_value=opener):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(_base_cfg(auth_type="bearer"), secret_val)
        self.assertNotIn(secret_val, str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

    def test_oauth2_error_responses_and_redirect_rejected(self):
        base = _base_cfg(
            auth_type="oauth2",
            username="cid",
            token_url="https://idp.example.com/oauth2/token",
        )
        bad_token_resps = [
            _json_resp({"error": "invalid_client"}),
            _json_resp({"token_type": "Bearer"}),
            _json_resp({"access_token": "tok", "token_type": "MAC"}),
            _json_resp(["not-an-object"]),
            _FakeHTTPResponse(302, b"", [("Location", "https://evil.example/token")]),
            _FakeHTTPResponse(401, b'{"error":"unauthorized"}'),
        ]
        for resp in bad_token_resps:
            opener = _MockOpener(lambda req, t, r=resp: r)
            with patch.object(api, "_build_opener", return_value=opener):
                with self.assertRaises(ValueError):
                    api.fetch_api(base, "my-client-secret")
            self.assertEqual(len(opener.requests), 1)

    def test_rfc8288_link_header_parser_edge_cases(self):
        # Multiple Link headers and unquoted rel=next.
        self.assertEqual(
            api._parse_link_header_next(
                [
                    '<https://api.example.com/p?f=a,b&o=0>; rel="first"',
                    "<https://api.example.com/p?f=a,b&o=10>; rel=next",
                ]
            ),
            "https://api.example.com/p?f=a,b&o=10",
        )
        # Multi-value rel attribute containing next.
        self.assertEqual(
            api._parse_link_header_next(
                ['<https://api.example.com/p?o=20>; title="a,b"; rel="collection next"']
            ),
            "https://api.example.com/p?o=20",
        )
        # Conflicting rel="next" targets rejected.
        with self.assertRaises(ValueError):
            api._parse_link_header_next(
                [
                    '<https://api.example.com/p?o=10>; rel="next"',
                    '<https://api.example.com/p?o=20>; rel="next"',
                ]
            )
        # Malformed Link header rejected.
        with self.assertRaises(ValueError):
            api._parse_link_header_next(['https://api.example.com/p; rel="next"'])


# ---------------------------------------------------------------------------
# 3. Vendor presets & end-to-end source_adapters.adapt() integration tests
# ---------------------------------------------------------------------------

class TestVendorPresetsAndAdapters(unittest.TestCase):
    def test_defender_odata_pagination_and_adapt(self):
        def handler(req, timeout):
            if req.full_url == "https://login.microsoftonline.com/t1/oauth2/v2.0/token":
                return _json_resp({"access_token": "mde-tok", "token_type": "Bearer", "expires_in": 3600})
            if "$skiptoken" not in req.full_url:
                self.assertIn("pagesize=2", req.full_url)
                return _json_resp(
                    {
                        "@odata.count": 3,
                        "@odata.nextLink": "https://api.security.microsoft.com/api/machines/SoftwareInventoryByMachine?pagesize=2&$skiptoken=p2",
                        "value": [
                            {
                                "DeviceId": "mde-dev-1",
                                "DeviceName": "ws01.corp",
                                "SoftwareName": "openssl",
                                "SoftwareVersion": "3.0.13",
                                "SoftwareVendor": "openssl",
                                "OSPlatform": "Windows11",
                                "DiskPaths": ["C:\\Program Files\\OpenSSL\\openssl.exe"],
                            },
                            {
                                "DeviceId": "mde-dev-1",
                                "DeviceName": "ws01.corp",
                                "SoftwareName": "curl",
                                "SoftwareVersion": "8.4.0",
                                "SoftwareVendor": "curl",
                                "OSPlatform": "Windows11",
                            },
                        ],
                    }
                )
            return _json_resp(
                {
                    "value": [
                        {
                            "DeviceId": "mde-dev-2",
                            "DeviceName": "ws02.corp",
                            "SoftwareName": "nginx",
                            "SoftwareVersion": "1.24.0",
                            "SoftwareVendor": "nginx",
                            "OSPlatform": "Ubuntu",
                        }
                    ]
                }
            )

        cfg = _base_cfg(
            profile="defender",
            url="https://api.security.microsoft.com/api/machines/SoftwareInventoryByMachine",
            auth_type="oauth2",
            username="mde-app",
            token_url="https://login.microsoftonline.com/t1/oauth2/v2.0/token",
            scope_oauth="https://api.security.microsoft.com/.default",
            page_size=2,
            snapshot=True,
        )
        opener = _MockOpener(handler)
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, "mde-secret")

        self.assertEqual(len(rows), 3)
        adapted = [rec for r in rows for rec in sa.adapt("defender", r)]
        self.assertEqual(len(adapted), 3)
        self.assertEqual({r["name"] for r in adapted}, {"openssl", "curl", "nginx"})
        self.assertTrue(all(r["kind"] == "software" for r in adapted))

    def test_intune_graph_managed_devices_odata_and_adapt(self):
        def handler(req, timeout):
            if req.full_url == "https://login.microsoftonline.com/t1/oauth2/v2.0/token":
                return _json_resp({"access_token": "graph-tok", "token_type": "Bearer", "expires_in": 3600})
            if "$skiptoken" not in req.full_url:
                self.assertIn("$top=1", req.full_url)
                return _json_resp(
                    {
                        "@odata.count": 2,
                        "@odata.nextLink": "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$top=1&$skiptoken=tok2",
                        "value": [
                            {
                                "id": "intune-dev-1",
                                "deviceName": "laptop-01",
                                "operatingSystem": "Windows",
                                "osVersion": "10.0.22631",
                                "azureADDeviceId": "aad-1111",
                                "serialNumber": "SN-001",
                                "lastSyncDateTime": "2026-12-15T10:00:00Z",
                            }
                        ],
                    }
                )
            return _json_resp(
                {
                    "value": [
                        {
                            "id": "intune-dev-2",
                            "deviceName": "macbook-02",
                            "operatingSystem": "macOS",
                            "osVersion": "14.6",
                            "azureADDeviceId": "aad-2222",
                            "serialNumber": "SN-002",
                            "lastSyncDateTime": "2026-12-15T10:05:00Z",
                        }
                    ]
                }
            )

        cfg = _base_cfg(
            profile="intune",
            url="https://graph.microsoft.com/v1.0/deviceManagement/managedDevices",
            auth_type="oauth2",
            username="graph-app",
            token_url="https://login.microsoftonline.com/t1/oauth2/v2.0/token",
            scope_oauth="https://graph.microsoft.com/.default",
            page_size=1,
            api_headers={"ConsistencyLevel": "eventual"},
            snapshot=True,
        )
        opener = _MockOpener(handler)
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, "graph-secret")
        self.assertEqual(len(rows), 2)
        adapted = [rec for r in rows for rec in sa.adapt("intune", r)]
        self.assertEqual([r["device_id"] for r in adapted], ["intune-dev-1", "intune-dev-2"])
        self.assertTrue(all(r["kind"] == "asset" for r in adapted))

    def test_sccm_adminservice_enterprise_internal_https_odata_and_adapt(self):
        def handler(req, timeout):
            if "$skiptoken" not in req.full_url:
                return _json_resp(
                    {
                        "@odata.nextLink": "https://10.20.30.40/AdminService/wmi/SMS_G_System_INSTALLED_SOFTWARE?$skiptoken=2",
                        "value": [
                            {
                                "ResourceID": 16777216,
                                "ProductName": "7-Zip",
                                "ProductVersion": "24.08",
                                "Publisher": "Igor Pavlov",
                                "InstalledLocation": "C:\\Program Files\\7-Zip\\",
                            }
                        ],
                    }
                )
            return _json_resp(
                {
                    "value": [
                        {
                            "ResourceID": 16777217,
                            "ProductName": "Git",
                            "ProductVersion": "2.47.0",
                            "Publisher": "The Git Development Community",
                            "InstalledLocation": "C:\\Program Files\\Git\\",
                        }
                    ]
                }
            )

        cfg = _base_cfg(
            profile="sccm",
            url="https://10.20.30.40/AdminService/wmi/SMS_G_System_INSTALLED_SOFTWARE",
            auth_type="bearer",
        )
        opener = _MockOpener(handler)
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, "sccm-token")
        self.assertEqual(len(rows), 2)
        # AdminService WMI uses ProductName/ProductVersion without trailing 0;
        # mapping translates those cleanly into source_adapters.adapt("sccm", ...).
        wmi_mapping = {
            "name": "ProductName",
            "version": "ProductVersion",
            "vendor": "Publisher",
            "path": "InstalledLocation",
        }
        adapted = [rec for r in rows for rec in sa.adapt("sccm", r, wmi_mapping)]
        self.assertEqual({r["name"] for r in adapted}, {"7-Zip", "Git"})
        self.assertEqual({r["device_id"] for r in adapted}, {"16777216", "16777217"})

    def test_servicenow_link_header_with_commas_and_x_total_count_and_adapt(self):
        # ServiceNow Link headers frequently contain commas inside sysparm_fields=...
        next_url = (
            "https://acme.service-now.com/api/now/table/cmdb_sam_sw_install"
            "?sysparm_display_value=all&sysparm_fields=sys_id,display_name,version,installed_on"
            "&sysparm_limit=1&sysparm_offset=1"
        )

        def handler(req, timeout):
            if "sysparm_offset=1" not in req.full_url:
                return _json_resp(
                    {
                        "result": [
                            {
                                "sys_id": {"value": "sw-row-1", "display_value": "sw-row-1"},
                                "display_name": {"value": "Apache Tomcat", "display_value": "Apache Tomcat"},
                                "version": {"value": "10.1.30", "display_value": "10.1.30"},
                                "installed_on": {"value": "ci-sysid-1", "display_value": "app01.acme"},
                                "sys_updated_on": {"value": "2026-12-15 12:00:00", "display_value": "2026-12-15 12:00:00"},
                            }
                        ]
                    },
                    headers=[
                        ("X-Total-Count", "2"),
                        (
                            "Link",
                            f'<{next_url}>; rel="next", '
                            f'<https://acme.service-now.com/api/now/table/cmdb_sam_sw_install?sysparm_offset=0>; rel="first"',
                        ),
                    ],
                )
            return _json_resp(
                {
                    "result": [
                        {
                            "sys_id": {"value": "sw-row-2", "display_value": "sw-row-2"},
                            "display_name": {"value": "PostgreSQL", "display_value": "PostgreSQL"},
                            "version": {"value": "16.4", "display_value": "16.4"},
                            "installed_on": {"value": "ci-sysid-2", "display_value": "db01.acme"},
                            "sys_updated_on": {"value": "2026-12-15 12:05:00", "display_value": "2026-12-15 12:05:00"},
                        }
                    ]
                },
                headers=[("X-Total-Count", "2")],
            )

        cfg = _base_cfg(
            profile="servicenow",
            url=(
                "https://acme.service-now.com/api/now/table/cmdb_sam_sw_install"
                "?sysparm_display_value=all&sysparm_fields=sys_id,display_name,version,installed_on"
            ),
            auth_type="basic",
            username="svc_sn",
            page_size=1,
            snapshot=True,
        )
        opener = _MockOpener(handler)
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, "sn-pass")

        self.assertEqual(len(rows), 2)
        adapted = [rec for r in rows for rec in sa.adapt("servicenow", r)]
        self.assertEqual({r["device_id"] for r in adapted}, {"ci-sysid-1", "ci-sysid-2"})
        self.assertEqual({r["name"] for r in adapted}, {"Apache Tomcat", "PostgreSQL"})

    def test_servicenow_display_value_false_and_offset_fallback(self):
        # ServiceNow default sysparm_display_value=false returns plain strings + {"link", "value"} refs.
        def handler(req, timeout):
            if "sysparm_offset=1" not in req.full_url:
                return _json_resp(
                    {
                        "result": [
                            {
                                "sys_id": "sw-1",
                                "display_name": "OpenJDK 21",
                                "version": "21.0.5",
                                "installed_on": {
                                    "link": "https://acme.service-now.com/api/now/table/cmdb_ci/ci-1",
                                    "value": "ci-1",
                                },
                                "sys_updated_on": "2026-12-15 12:00:00",
                            }
                        ]
                    },
                    headers=[("X-Total-Count", "2")],
                )
            return _json_resp(
                {
                    "result": [
                        {
                            "sys_id": "sw-2",
                            "display_name": "curl",
                            "version": "8.10.0",
                            "installed_on": {
                                "link": "https://acme.service-now.com/api/now/table/cmdb_ci/ci-2",
                                "value": "ci-2",
                            },
                            "sys_updated_on": "2026-12-15 12:01:00",
                        }
                    ]
                },
                headers=[("X-Total-Count", "2")],
            )

        cfg = _base_cfg(
            profile="servicenow",
            url="https://acme.service-now.com/api/now/table/cmdb_sam_sw_install?sysparm_display_value=false&sysparm_offset=0",
            auth_type="basic",
            username="svc_sn",
            page_size=1,
            snapshot=True,
        )
        opener = _MockOpener(handler)
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, "sn-pass")
        adapted = [rec for r in rows for rec in sa.adapt("servicenow", r)]
        self.assertEqual({r["device_id"] for r in adapted}, {"ci-1", "ci-2"})

    def test_defender_machines_uses_dollar_top_and_crowdstrike_null_total(self):
        # Defender /api/machines uses $top (not pagesize).
        opener_mde = _MockOpener(
            lambda req, t: _json_resp(
                {
                    "value": [
                        {
                            "id": "mde-m1",
                            "computerDnsName": "app01.corp",
                            "osPlatform": "Linux",
                            "lastIpAddress": "10.1.2.3",
                            "lastExternalIpAddress": "198.51.100.10",
                        }
                    ]
                }
            )
        )
        with patch.object(api, "_build_opener", return_value=opener_mde):
            mde_rows = api.fetch_api(
                _base_cfg(
                    profile="defender",
                    url="https://api.security.microsoft.com/api/machines",
                    auth_type="bearer",
                    page_size=50,
                ),
                "tok",
            )
        self.assertIn("$top=50", opener_mde.requests[0]["url"])
        adapted_mde = sa.adapt("defender", mde_rows[0])
        self.assertEqual({r["kind"] for r in adapted_mde}, {"asset", "address"})

        # CrowdStrike /discover/combined/hosts/v1 with meta.pagination.total == null.
        opener_cs = _MockOpener(
            lambda req, t: _json_resp(
                {
                    "meta": {"pagination": {"after": "", "limit": 100, "total": None}},
                    "resources": [
                        {
                            "id": "disc-host-1",
                            "aid": "aid-host-1",
                            "hostname": "edge01",
                            "platform_name": "Linux",
                            "network_interfaces": [{"local_ip": "10.5.6.7"}],
                        }
                    ],
                    "errors": [],
                }
            )
        )
        with patch.object(api, "_build_opener", return_value=opener_cs):
            cs_rows = api.fetch_api(
                _base_cfg(
                    profile="crowdstrike",
                    url="https://api.crowdstrike.com/discover/combined/hosts/v1",
                    auth_type="bearer",
                ),
                "cs-tok",
            )
        adapted_cs = sa.adapt("crowdstrike", cs_rows[0])
        self.assertEqual({r["kind"] for r in adapted_cs}, {"asset", "address"})

    def test_crowdstrike_discover_combined_cursor_pagination_and_adapt(self):
        def handler(req, timeout):
            if req.full_url == "https://api.crowdstrike.com/oauth2/token":
                return _json_resp(
                    {"access_token": "cs-tok", "token_type": "bearer", "expires_in": 1799},
                    status=201,
                )
            if "after=cursor-page-2" not in req.full_url:
                self.assertIn("limit=1", req.full_url)
                return _json_resp(
                    {
                        "meta": {"pagination": {"after": "cursor-page-2", "limit": 1, "offset": 1, "total": 2}},
                        "resources": [
                            {
                                "id": "cs-app-1",
                                "name": "OpenSSH",
                                "version": "9.6p1",
                                "vendor": "OpenBSD",
                                "installation_paths": ["/usr/sbin/sshd"],
                                "host": {"aid": "aid-1111", "id": "disc-1", "hostname": "web01", "platform_name": "Linux"},
                                "last_updated_timestamp": "2026-12-15T11:00:00Z",
                            }
                        ],
                        "errors": [],
                    }
                )
            return _json_resp(
                {
                    "meta": {"pagination": {"limit": 1, "offset": 2, "total": 2}},
                    "resources": [
                        {
                            "id": "cs-app-2",
                            "name": "redis-server",
                            "version": "7.2.5",
                            "vendor": "Redis",
                            "installation_paths": ["/usr/bin/redis-server"],
                            "host": {"aid": "aid-2222", "id": "disc-2", "hostname": "cache01", "platform_name": "Linux"},
                            "last_updated_timestamp": "2026-12-15T11:02:00Z",
                        }
                    ],
                    "errors": [],
                }
            )

        cfg = _base_cfg(
            profile="crowdstrike",
            url="https://api.crowdstrike.com/discover/combined/applications/v1",
            auth_type="oauth2",
            username="cs-cid",
            token_url="https://api.crowdstrike.com/oauth2/token",
            page_size=1,
            snapshot=True,
        )
        opener = _MockOpener(handler)
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, "cs-secret")

        self.assertEqual(len(rows), 2)
        adapted = [rec for r in rows for rec in sa.adapt("crowdstrike", r)]
        self.assertEqual({r["device_id"] for r in adapted}, {"aid-1111", "aid-2222"})
        self.assertEqual({r["name"] for r in adapted}, {"OpenSSH", "redis-server"})

    def test_tanium_asset_cursor_and_end_of_reader_and_adapt(self):
        def handler(req, timeout):
            hdrs = {k.lower(): v for k, v in req.header_items()}
            self.assertEqual(hdrs["session"], "tanium-api-tok")
            self.assertEqual(hdrs["tanium_server"], "tanium.corp.local")
            if "minimumAssetId=101" not in req.full_url:
                return _json_resp(
                    {
                        "meta": {"nextAssetId": 101, "endOfReader": False},
                        "data": [
                            {
                                "computer_id": "tan-1",
                                "computer_name": "srv01",
                                "os_platform": "Linux",
                                "installed_applications": [
                                    {"name": "python3", "version": "3.11.9", "vendor": "PSF"}
                                ],
                            }
                        ],
                    }
                )
            # Final page sets endOfReader=True even though nextAssetId is still populated.
            return _json_resp(
                {
                    "meta": {"nextAssetId": 201, "endOfReader": True},
                    "data": [
                        {
                            "computer_id": "tan-2",
                            "computer_name": "srv02",
                            "os_platform": "Windows",
                            "installed_applications": [
                                {"name": "Google Chrome", "version": "131.0", "vendor": "Google"}
                            ],
                        }
                    ],
                }
            )

        cfg = _base_cfg(
            profile="tanium",
            url="https://tanium.corp.local/plugin/products/asset/v1/assets?viewId=2&minimumAssetId=1",
            auth_type="header",
            username="session",
            api_headers={"tanium_server": "tanium.corp.local"},
            page_size=100,
            snapshot=True,
        )
        opener = _MockOpener(handler)
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, "tanium-api-tok")

        self.assertEqual(len(rows), 2)
        adapted = [rec for r in rows for rec in sa.adapt("tanium", r)]
        sw = [r for r in adapted if r["kind"] == "software"]
        self.assertEqual({r["name"] for r in sw}, {"python3", "Google Chrome"})

    def test_tenable_get_assets_and_single_chunk_and_5000_cap_fail_closed(self):
        # Small fleet under cap succeeds and adapts.
        cfg = _base_cfg(
            profile="tenable",
            url="https://cloud.tenable.com/assets",
            auth_type="tenable",
            username="ak-1",
            snapshot=True,
        )
        opener = _MockOpener(
            lambda req, t: _json_resp(
                {
                    "assets": [
                        {
                            "id": "ten-asset-1",
                            "hostnames": ["web01.example"],
                            "ipv4s": ["10.1.2.3"],
                            "installed_software": ["cpe:2.3:a:nginx:nginx:1.25.0:*:*:*:*:*:*:*"],
                        }
                    ],
                    "total": 1,
                }
            )
        )
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, "sk-1")
        adapted = [rec for r in rows for rec in sa.adapt("tenable", r)]
        self.assertTrue(any(r["kind"] == "software" and r["name"] == "nginx" for r in adapted))

        # Capped fleet (total > returned without pagination) MUST fail closed!
        opener_capped = _MockOpener(
            lambda req, t: _json_resp(
                {"assets": [{"id": "ten-asset-1"}], "total": 12000}
            )
        )
        with patch.object(api, "_build_opener", return_value=opener_capped):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(cfg, "sk-1")
        self.assertIn("12000", str(ctx.exception))

        # Single export chunk served as application/octet-stream with snapshot=False works.
        chunk_cfg = _base_cfg(
            profile="tenable",
            url="https://cloud.tenable.com/assets/export/exp-uuid/chunks/1",
            auth_type="tenable",
            username="ak-1",
            snapshot=False,
        )
        opener_chunk = _MockOpener(
            lambda req, t: _json_resp(
                [{"id": "ten-asset-2", "hostnames": ["db01.example"]}],
                content_type="application/octet-stream",
            )
        )
        with patch.object(api, "_build_opener", return_value=opener_chunk):
            chunk_rows = api.fetch_api(chunk_cfg, "sk-1")
        self.assertEqual(len(chunk_rows), 1)
        self.assertEqual(sa.adapt("tenable", chunk_rows[0])[0]["device_id"], "ten-asset-2")

    def test_cyclonedx_spdx_and_swinv_single_documents_and_adapt(self):
        # CycloneDX
        cdx_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "type": "library",
                    "name": "openssl",
                    "version": "3.0.14",
                    "purl": "pkg:deb/debian/openssl@3.0.14",
                }
            ],
        }
        opener = _MockOpener(lambda req, t: _json_resp(cdx_doc, content_type="application/vnd.cyclonedx+json"))
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(
                _base_cfg(
                    profile="cyclonedx",
                    url="https://dtrack.corp.local/api/v1/bom/cyclonedx/project/p1",
                    auth_type="header",
                    username="X-Api-Key",
                    pagination="none",
                ),
                "dt-key",
            )
        self.assertEqual(len(rows), 1)
        adapted = sa.adapt("cyclonedx", rows[0], {"device_id": "=host-uuid-01"})
        self.assertEqual(adapted[0]["name"], "openssl")

        # SPDX
        spdx_doc = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "device_id": "spdx-host-01",
            "packages": [
                {
                    "SPDXID": "SPDXRef-Pkg-1",
                    "name": "zlib",
                    "versionInfo": "1.3.1",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": "pkg:rpm/rhel/zlib@1.3.1",
                        }
                    ],
                }
            ],
        }
        opener = _MockOpener(lambda req, t: _json_resp(spdx_doc))
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(_base_cfg(profile="spdx", url="https://sbom.corp.local/host.spdx.json"), None)
        adapted = sa.adapt("spdx", rows[0])
        self.assertEqual(adapted[0]["name"], "zlib")

        # swinv full JSON scan report
        swinv_doc = {
            "tool": {"name": "swinv", "version": "1.0"},
            "scan": {"incomplete": False, "timestamp": "2026-12-15T12:00:00Z"},
            "host": {"hostname": "app01", "machine_id": "mach-001", "os_id": "ubuntu", "os_version_id": "24.04"},
            "components": [
                {"name": "bash", "version": "5.2.21", "type": "deb", "purl": "pkg:deb/ubuntu/bash@5.2.21"}
            ],
        }
        opener = _MockOpener(lambda req, t: _json_resp(swinv_doc))
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(_base_cfg(profile="swinv", url="https://swinv.corp.local/app01.json"), None)
        adapted = sa.adapt("swinv", rows[0])
        self.assertTrue(any(r["kind"] == "software" and r["name"] == "bash" for r in adapted))


# ---------------------------------------------------------------------------
# 4. Generic pagination modes (link, offset, page, cursor, none, auto)
# ---------------------------------------------------------------------------

class TestGenericPaginationModes(unittest.TestCase):
    def test_offset_pagination_with_server_capped_page_size(self):
        # Client asks page_size=10, server caps to 2 items/page with total=5.
        dataset = [{"kind": "asset", "device_id": f"d-{i}"} for i in range(5)]

        def handler(req, timeout):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(req.full_url).query)
            offset = int(q.get("offset", ["0"])[0])
            return _json_resp({"records": dataset[offset : offset + 2], "total": 5})

        opener = _MockOpener(handler)
        cfg = _base_cfg(
            url="https://api.example.com/assets",
            pagination="offset",
            records_path="records",
            page_size=10,
            offset_param="offset",
            snapshot=True,
        )
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, None)
        self.assertEqual([r["device_id"] for r in rows], [f"d-{i}" for i in range(5)])
        self.assertEqual(len(opener.requests), 3)

    def test_page_pagination_with_total_pages(self):
        pages = {
            1: {"data": {"items": [{"kind": "asset", "device_id": "p1"}]}, "total_pages": 3, "total": 3},
            2: {"data": {"items": [{"kind": "asset", "device_id": "p2"}]}, "total_pages": 3, "total": 3},
            3: {"data": {"items": [{"kind": "asset", "device_id": "p3"}]}, "total_pages": 3, "total": 3},
        }

        def handler(req, timeout):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(req.full_url).query)
            pg = int(q.get("p", ["1"])[0])
            return _json_resp(pages[pg])

        opener = _MockOpener(handler)
        cfg = _base_cfg(
            url="https://api.example.com/assets",
            pagination="page",
            records_path="data.items",
            page_param="p",
            snapshot=True,
        )
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, None)
        self.assertEqual([r["device_id"] for r in rows], ["p1", "p2", "p3"])

    def test_hal_relative_link_pagination(self):
        def handler(req, timeout):
            if "cursor=2" not in req.full_url:
                return _json_resp(
                    {
                        "items": [{"kind": "asset", "device_id": "a1"}],
                        "_links": {"next": {"href": "/v1/assets?cursor=2"}},
                    }
                )
            return _json_resp({"items": [{"kind": "asset", "device_id": "a2"}], "_links": {}})

        opener = _MockOpener(handler)
        cfg = _base_cfg(url="https://api.example.com/v1/assets", pagination="link")
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, None)
        self.assertEqual([r["device_id"] for r in rows], ["a1", "a2"])

    def test_custom_cursor_pagination(self):
        def handler(req, timeout):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(req.full_url).query)
            tok = q.get("page_token", [""])[0]
            if not tok:
                return _json_resp({"payload": {"rows": [{"device_id": "c1"}]}, "paging": {"next_tok": "t2"}})
            if tok == "t2":
                return _json_resp({"payload": {"rows": [{"device_id": "c2"}]}, "paging": {"next_tok": ""}})
            raise AssertionError(f"unexpected token {tok}")

        opener = _MockOpener(handler)
        cfg = _base_cfg(
            url="https://api.example.com/v1/rows",
            pagination="cursor",
            records_path="payload.rows",
            cursor_field="paging.next_tok",
            cursor_param="page_token",
        )
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(cfg, None)
        self.assertEqual([r["device_id"] for r in rows], ["c1", "c2"])

    def test_pagination_none_rejects_paginated_response(self):
        for payload, hdrs in (
            ({"items": [{"id": 1}], "next_link": "https://api.example.com/p2"}, []),
            ({"items": [{"id": 1}], "has_more": True}, []),
            ({"items": [{"id": 1}], "next_cursor": "abc"}, []),
            ({"items": [{"id": 1}], "total": 2}, []),
            ({"items": [{"id": 1}]}, [("Link", '<https://api.example.com/p2>; rel="next"')]),
        ):
            opener = _MockOpener(lambda req, t, p=payload, h=hdrs: _json_resp(p, headers=h))
            with self.subTest(payload=payload, hdrs=hdrs), patch.object(api, "_build_opener", return_value=opener):
                with self.assertRaises(ValueError):
                    api.fetch_api(_base_cfg(pagination="none"), None)


# ---------------------------------------------------------------------------
# 5. Security: redirects, origin isolation, loops, bounds, gzip bombs, retries, DNS
# ---------------------------------------------------------------------------

class TestSecurityAndBounds(unittest.TestCase):
    def test_redirects_refused_without_following(self):
        for code in (301, 302, 303, 307, 308):
            opener = _MockOpener(
                lambda req, t, c=code: _FakeHTTPResponse(
                    c, b"", [("Location", "https://evil.example.com/steal")]
                )
            )
            with self.subTest(code=code), patch.object(api, "_build_opener", return_value=opener):
                with self.assertRaises(ValueError) as ctx:
                    api.fetch_api(_base_cfg(auth_type="bearer"), "my-secret")
            self.assertIn("redirect", str(ctx.exception).lower())
            self.assertEqual(len(opener.requests), 1)

        # Also test real _NoRedirects handler returns None.
        self.assertIsNone(api._NoRedirects().redirect_request(None, None, 302, "Found", {}, "https://evil.example"))

    def test_cross_origin_and_downgrade_pagination_links_refused_before_request(self):
        bad_links = [
            "https://evil.example.com/v1/items?page=2",
            "https://sub.api.example.com/v1/items?page=2",
            "https://api.example.com:8443/v1/items?page=2",
            "http://api.example.com/v1/items?page=2",
            "//evil.example.com/v1/items?page=2",
            "https://user:pass@api.example.com/v1/items?page=2",
        ]
        for bad in bad_links:
            opener = _MockOpener(
                lambda req, t, b=bad: _json_resp({"value": [{"id": 1}], "@odata.nextLink": b})
            )
            with self.subTest(next_link=bad), patch.object(api, "_build_opener", return_value=opener):
                with self.assertRaises(ValueError):
                    api.fetch_api(_base_cfg(auth_type="bearer"), "tok-1234")
            # Crucial: ONLY the initial request was made; credentials were NEVER sent to bad link!
            self.assertEqual(len(opener.requests), 1)

    def test_pagination_loop_detection_url_cursor_and_duplicate_pages(self):
        # Link loop (page 1 links back to itself).
        opener = _MockOpener(
            lambda req, t: _json_resp(
                {"value": [{"id": 1}], "@odata.nextLink": "https://api.example.com/v1/software"}
            )
        )
        with patch.object(api, "_build_opener", return_value=opener):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(_base_cfg(), None)
        self.assertIn("loop", str(ctx.exception).lower())

        # Cursor loop.
        opener = _MockOpener(
            lambda req, t: _json_resp({"items": [{"id": 1}], "next_cursor": "same-tok"})
        )
        with patch.object(api, "_build_opener", return_value=opener):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(
                    _base_cfg(pagination="cursor", cursor_field="next_cursor", cursor_param="cursor"),
                    None,
                )
        self.assertIn("loop", str(ctx.exception).lower())

        # Server ignoring offset parameter returns identical page 2.
        opener = _MockOpener(lambda req, t: _json_resp({"items": [{"id": 1}, {"id": 2}]}))
        with patch.object(api, "_build_opener", return_value=opener):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(_base_cfg(pagination="offset", page_size=2), None)
        self.assertIn("duplicate page", str(ctx.exception).lower())

    def test_page_byte_total_byte_page_count_record_count_and_time_bounds(self):
        # Per-page byte limit (with and without Content-Length).
        big_payload = json.dumps([{"x": "a" * 500}]).encode("utf-8")
        for include_cl in (True, False):
            hdrs = [("Content-Type", "application/json")]
            if include_cl:
                hdrs.append(("Content-Length", str(len(big_payload))))
            opener = _MockOpener(lambda req, t, h=hdrs: _FakeHTTPResponse(200, big_payload, h))
            with patch.object(api, "_build_opener", return_value=opener), patch.object(api, "MAX_PAGE_BYTES", 200):
                with self.assertRaises(ValueError):
                    api.fetch_api(_base_cfg(), None)

        # Cumulative byte limit across pages.
        def two_pages(req, t):
            if "p=2" not in req.full_url:
                return _json_resp({"items": [{"d": "x" * 80}], "next_link": "https://api.example.com/v1/software?p=2"})
            return _json_resp({"items": [{"d": "y" * 80}]})

        opener = _MockOpener(two_pages)
        with patch.object(api, "_build_opener", return_value=opener), patch.object(api, "MAX_TOTAL_BYTES", 150):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(_base_cfg(), None)
        self.assertIn("cumulative response size", str(ctx.exception).lower())

        # MAX_PAGES hit before completion -> fail closed.
        def infinite_pages(req, t):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(req.full_url).query)
            n = int(q.get("p", ["1"])[0])
            return _json_resp({"items": [{"id": n}], "next_link": f"https://api.example.com/v1/software?p={n + 1}"})

        opener = _MockOpener(infinite_pages)
        with patch.object(api, "_build_opener", return_value=opener), patch.object(api, "MAX_PAGES", 3):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(_base_cfg(), None)
        self.assertIn("page limit", str(ctx.exception).lower())

        # MAX_RECORDS exceeded -> fail closed.
        opener = _MockOpener(lambda req, t: _json_resp([{"id": 1}, {"id": 2}, {"id": 3}]))
        with patch.object(api, "_build_opener", return_value=opener), patch.object(api, "MAX_RECORDS", 2):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(_base_cfg(), None)
        self.assertIn("record count", str(ctx.exception).lower())

        # Wall-clock deadline exceeded -> fail closed.
        ticks = iter([1000.0, 1005.0, 1010.0])
        opener = _MockOpener(lambda req, t: _json_resp([{"id": 1}]))
        with patch.object(api, "_build_opener", return_value=opener), patch.object(
            api, "MAX_TOTAL_SECONDS", 2.0
        ), patch.object(api, "_monotonic", side_effect=lambda: next(ticks, 2000.0)):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(_base_cfg(), None)
        self.assertIn("time limit", str(ctx.exception).lower())

    def test_gzip_valid_and_gzip_bomb_rejected(self):
        # Valid gzip response decodes cleanly.
        opener = _MockOpener(lambda req, t: _json_resp([{"id": "ok"}], gzip_body=True))
        with patch.object(api, "_build_opener", return_value=opener):
            rows = api.fetch_api(_base_cfg(), None)
        self.assertEqual(rows, [{"id": "ok"}])

        # Gzip bomb: tiny compressed payload expanding past MAX_PAGE_BYTES is rejected.
        huge_uncompressed = json.dumps([{"pad": "A" * 50_000}]).encode("utf-8")
        bomb_gz = gzip.compress(huge_uncompressed)
        self.assertLess(len(bomb_gz), 500)
        opener = _MockOpener(
            lambda req, t: _FakeHTTPResponse(
                200,
                bomb_gz,
                [
                    ("Content-Type", "application/json"),
                    ("Content-Encoding", "gzip"),
                    ("Content-Length", str(len(bomb_gz))),
                ],
            )
        )
        with patch.object(api, "_build_opener", return_value=opener), patch.object(api, "MAX_PAGE_BYTES", 2048):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(_base_cfg(), None)
        self.assertIn("decompressed payload exceeds", str(ctx.exception).lower())

        # Unsupported Content-Encoding rejected.
        opener_br = _MockOpener(
            lambda req, t: _FakeHTTPResponse(200, b"{}", [("Content-Type", "application/json"), ("Content-Encoding", "br")])
        )
        with patch.object(api, "_build_opener", return_value=opener_br):
            with self.assertRaises(ValueError):
                api.fetch_api(_base_cfg(), None)

    def test_rate_limit_retries_and_caps(self):
        attempts = {"n": 0}
        slept: List[float] = []

        def retry_handler(req, t):
            attempts["n"] += 1
            if attempts["n"] < 3:
                return _FakeHTTPResponse(429, b'{"error":"rate"}', [("Retry-After", "2")])
            return _json_resp([{"id": "recovered"}])

        opener = _MockOpener(retry_handler)
        with patch.object(api, "_build_opener", return_value=opener), patch.object(
            api, "_sleep", side_effect=slept.append
        ):
            rows = api.fetch_api(_base_cfg(), None)
        self.assertEqual(rows, [{"id": "recovered"}])
        self.assertEqual(slept, [2.0, 2.0])

        # Hostile huge Retry-After fails closed without sleeping.
        slept.clear()
        opener_huge = _MockOpener(
            lambda req, t: _FakeHTTPResponse(429, b"", [("Retry-After", "999")])
        )
        with patch.object(api, "_build_opener", return_value=opener_huge), patch.object(
            api, "_sleep", side_effect=slept.append
        ):
            with self.assertRaises(ValueError):
                api.fetch_api(_base_cfg(), None)
        self.assertEqual(slept, [])

        # 401 is NEVER retried.
        opener_401 = _MockOpener(lambda req, t: _FakeHTTPResponse(401, b'{"error":"unauth"}'))
        with patch.object(api, "_build_opener", return_value=opener_401):
            with self.assertRaises(ValueError):
                api.fetch_api(_base_cfg(), None)
        self.assertEqual(len(opener_401.requests), 1)

    def test_dns_rebinding_ip_validation_in_safe_https_connection(self):
        # Hostname resolving to loopback or cloud metadata (even alongside a valid IP) MUST be rejected.
        for fake_addrs in (
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
            [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 443)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
            ],
            [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00:ec2::254", 443, 0, 0))],
        ):
            conn = api._SafeHTTPSConnection("rebind.example.com", 443, context=api._create_ssl_context())
            with self.subTest(addrs=fake_addrs), patch.object(
                socket, "getaddrinfo", return_value=fake_addrs
            ), patch.object(socket, "socket") as mock_sock:
                with self.assertRaises(ValueError):
                    conn.connect()
                # No TCP socket was ever created!
                mock_sock.assert_not_called()


# ---------------------------------------------------------------------------
# 6. Completeness, error, truncation, and snapshot integrity rejection tests
# ---------------------------------------------------------------------------

class TestCompletenessAndSnapshotRejection(unittest.TestCase):
    def test_rejects_incomplete_http_xml_html_and_strict_json_errors(self):
        bad_responses = [
            _FakeHTTPResponse(206, b'[{"id": 1}]', [("Content-Type", "application/json")]),
            _FakeHTTPResponse(204, b"", [("Content-Type", "application/json")]),
            _FakeHTTPResponse(200, b'[{"id": 1}]', [("Content-Type", "application/json"), ("Content-Length", "999")]),
            _FakeHTTPResponse(200, b'[{"id": 1}]', [("Content-Type", "application/json")], incomplete_read=True),
            _FakeHTTPResponse(200, b"<html><body>Login</body></html>", [("Content-Type", "text/html")]),
            _FakeHTTPResponse(200, b"<?xml version='1.0'?><HOST_LIST/>", [("Content-Type", "application/xml")]),
            _FakeHTTPResponse(200, b'{"a": 1, "a": 2}', [("Content-Type", "application/json")]),
            _FakeHTTPResponse(200, b'[{"v": NaN}]', [("Content-Type", "application/json")]),
            _FakeHTTPResponse(200, b'[{"id": 1}', [("Content-Type", "application/json")]),
            _FakeHTTPResponse(200, b'[{"id": 1}]\x00', [("Content-Type", "application/json")]),
        ]
        for resp in bad_responses:
            opener = _MockOpener(lambda req, t, r=resp: r)
            with patch.object(api, "_build_opener", return_value=opener):
                with self.assertRaises(ValueError):
                    api.fetch_api(_base_cfg(), None)

    def test_rejects_mid_pagination_error_never_returns_partial_pages(self):
        def fail_page_2(req, t):
            if "p=2" not in req.full_url:
                return _json_resp({"value": [{"id": 1}], "@odata.nextLink": "https://api.example.com/v1/software?p=2"})
            return _FakeHTTPResponse(500, b'{"error":"internal"}')

        opener = _MockOpener(fail_page_2)
        with patch.object(api, "_build_opener", return_value=opener):
            with self.assertRaises(ValueError):
                api.fetch_api(_base_cfg(snapshot=True), None)

    def test_rejects_envelope_errors_truncation_flags_and_unmapped_cursors(self):
        bad_envelopes = [
            {"resources": [{"id": 1}], "errors": [{"code": 500, "message": "partial"}]},
            {"result": [{"id": 1}], "error": {"message": "ACL denied"}},
            {"items": [{"id": 1}], "truncated": True},
            {"items": [{"id": 1}], "partial": True},
            {"items": [{"id": 1}], "incomplete": True},
            {"items": [{"id": 1}], "complete": False},
            {"items": [{"id": 1}], "status": "running"},
            {"items": [{"id": 1}], "has_more": True},
            {"items": [{"id": 1}], "next_cursor": "tok-unconfigured"},
            {"meta": {"endOfReader": False}, "data": [{"id": 1}]},
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"properties": [{"name": "swinv:scan:incomplete", "value": "true"}]},
                "components": [],
            },
            {
                "tool": {"name": "swinv"},
                "scan": {"incomplete": True},
                "host": {"machine_id": "m1"},
                "components": [],
            },
        ]
        for idx, env in enumerate(bad_envelopes):
            profile = "cyclonedx" if idx == 10 else ("swinv" if idx == 11 else "generic")
            opener = _MockOpener(lambda req, t, e=env: _json_resp(e))
            with self.subTest(idx=idx), patch.object(api, "_build_opener", return_value=opener):
                with self.assertRaises(ValueError):
                    api.fetch_api(_base_cfg(profile=profile), None)

    def test_snapshot_rejects_total_count_drift_and_mismatch(self):
        # X-Total-Count changes from 2 on page 1 to 3 on page 2 during snapshot -> reject!
        def drifting(req, t):
            if "p=2" not in req.full_url:
                return _json_resp(
                    {"result": [{"id": 1}]},
                    headers=[
                        ("X-Total-Count", "2"),
                        ("Link", '<https://acme.service-now.com/api/now/table/cmdb_ci_computer?p=2>; rel="next"'),
                    ],
                )
            return _json_resp({"result": [{"id": 2}]}, headers=[("X-Total-Count", "3")])

        opener = _MockOpener(drifting)
        cfg = _base_cfg(
            profile="servicenow",
            url="https://acme.service-now.com/api/now/table/cmdb_ci_computer",
            snapshot=True,
        )
        with patch.object(api, "_build_opener", return_value=opener):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(cfg, None)
        self.assertIn("changed during snapshot", str(ctx.exception).lower())

        # Snapshot returning MORE items than declared total (duplicate drift) -> reject!
        opener_over = _MockOpener(
            lambda req, t: _json_resp({"value": [{"id": 1}, {"id": 2}], "@odata.count": 1})
        )
        with patch.object(api, "_build_opener", return_value=opener_over):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(_base_cfg(snapshot=True), None)
        self.assertIn("mismatch", str(ctx.exception).lower())


# ---------------------------------------------------------------------------
# 7. Real local TLS server integration tests (verifies real ssl + sockets)
# ---------------------------------------------------------------------------

class TestRealLocalTlsIntegration(unittest.TestCase):
    """Spins up an ephemeral loopback HTTPS server to verify real TLS verification
    and redirect refusal through _SafeHTTPSConnection and _NoRedirects."""

    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("openssl") is None:
            raise unittest.SkipTest("openssl binary not available for local TLS cert generation")
        cls._tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(cls._tmpdir.name)

        # Generate a local test CA (with OpenSSL 3.x required basicConstraints & keyUsage)
        # plus a server cert valid for IP:127.0.0.1.
        ca_key = tmp / "ca.key"
        ca_crt = tmp / "ca.crt"
        ca_ext = tmp / "ca.cnf"
        ca_ext.write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
            "[dn]\nCN=RiskabilityTestCA\n"
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE\n"
            "keyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n",
            encoding="utf-8",
        )
        srv_key = tmp / "srv.key"
        srv_csr = tmp / "srv.csr"
        srv_crt = tmp / "srv.crt"
        ext_cfg = tmp / "ext.cnf"
        ext_cfg.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=IP:127.0.0.1\n",
            encoding="utf-8",
        )

        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1",
             "-config", str(ca_ext)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(srv_key), "-out", str(srv_csr),
             "-subj", "/CN=127.0.0.1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "x509", "-req", "-in", str(srv_csr),
             "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
             "-out", str(srv_crt), "-days", "1", "-extfile", str(ext_cfg)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        cls.ca_crt = str(ca_crt)

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", f"https://127.0.0.1:{self.server.server_port}/items")
                    self.end_headers()
                    return
                if self.path == "/items":
                    body = json.dumps(
                        {"value": [{"kind": "asset", "device_id": "tls-1"}]}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header(
                        "Link",
                        f'<https://127.0.0.1:{self.server.server_port}/items?p=2>; rel="next"',
                    )
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/items?p=2":
                    body = json.dumps(
                        {"value": [{"kind": "asset", "device_id": "tls-2"}]}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
        cls.server.socket = srv_ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "server"):
            cls.server.shutdown()
            cls.server.server_close()
        if hasattr(cls, "_tmpdir"):
            cls._tmpdir.cleanup()

    def test_loopback_blocked_by_default(self):
        with self.assertRaises(ValueError):
            api.fetch_api(_base_cfg(url=f"https://127.0.0.1:{self.port}/items"), None)

    def test_untrusted_ca_fails_tls_verification(self):
        with patch.object(api, "_ALLOW_LOOPBACK_FOR_TESTS", True):
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(_base_cfg(url=f"https://127.0.0.1:{self.port}/items"), None)
        self.assertIn("tls", str(ctx.exception).lower())

    def test_trusted_ca_succeeds_over_real_tls_and_refuses_redirect(self):
        def trusted_ctx() -> ssl.SSLContext:
            ctx = ssl.create_default_context(cafile=self.ca_crt)
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            return ctx

        with patch.object(api, "_ALLOW_LOOPBACK_FOR_TESTS", True), patch.object(
            api, "_create_ssl_context", side_effect=trusted_ctx
        ):
            rows = api.fetch_api(
                _base_cfg(url=f"https://127.0.0.1:{self.port}/items", auth_type="bearer"),
                "live-tls-secret",
            )
            self.assertEqual([r["device_id"] for r in rows], ["tls-1", "tls-2"])

            # Hostname mismatch fails TLS verification even with trusted CA.
            with self.assertRaises(ValueError) as ctx_host:
                api.fetch_api(
                    _base_cfg(url=f"https://localhost:{self.port}/items", auth_type="bearer"),
                    "live-tls-secret",
                )
            self.assertIn("tls", str(ctx_host.exception).lower())

            # Real 302 redirect is refused and never followed.
            with self.assertRaises(ValueError) as ctx:
                api.fetch_api(
                    _base_cfg(url=f"https://127.0.0.1:{self.port}/redirect", auth_type="bearer"),
                    "live-tls-secret",
                )
            self.assertIn("redirect", str(ctx.exception).lower())
            self.assertNotIn("live-tls-secret", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
