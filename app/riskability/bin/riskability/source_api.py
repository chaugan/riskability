"""Direct HTTPS JSON vendor API collection for Riskability source adapters.

Pure Python 3.9+ standard library implementation with no Splunk dependencies
and no persistence. Other modules own source configuration storage, Splunk
password storage, scheduling, UI, and state reconciliation.

Public API
----------
- ``validate_api(cfg)`` validates flat API configuration and vendor/profile
  compatibility, returning ``None`` or raising ``ValueError``.
- ``fetch_api(cfg, secret=None)`` executes bounded, TLS-verified, same-origin
  paginated HTTPS GET collection and returns a list of raw record dicts ready
  for ``source_adapters.adapt(profile, row, mapping)``.
"""

from __future__ import annotations

import base64
import datetime as _dt
import email.utils
import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from . import source_adapters as adapters

# ---------------------------------------------------------------------------
# Public constants and bounds
# ---------------------------------------------------------------------------

AUTH_TYPES: Tuple[str, ...] = (
    "none",
    "bearer",
    "basic",
    "oauth2",
    "header",
    "tenable",
)

PAGINATION_MODES: Tuple[str, ...] = (
    "auto",
    "link",
    "offset",
    "page",
    "cursor",
    "none",
)

# Operational safety bounds. Tests may monkeypatch these constants to verify
# limit enforcement without allocating large payloads or waiting minutes.
DEFAULT_TIMEOUT_SECONDS: float = 30.0
MAX_TOTAL_SECONDS: float = 180.0
MAX_PAGES: int = 500
MAX_PAGE_BYTES: int = 16 * 1024 * 1024
MAX_TOTAL_BYTES: int = 64 * 1024 * 1024
MAX_TOKEN_BYTES: int = 256 * 1024
MAX_RECORDS: int = 100_000
MAX_PAGE_SIZE: int = 10_000
MAX_RETRIES: int = 3
MAX_RETRY_AFTER_SECONDS: float = 15.0
MAX_TOKEN_REFRESHES: int = 3
MAX_HEADERS: int = 32
MAX_URL_LENGTH: int = 2048
MAX_HEADER_VALUE_LENGTH: int = 2048
MAX_DOT_PATH_LENGTH: int = 256
MAX_DOT_PATH_SEGMENTS: int = 16
MAX_EMPTY_CURSOR_PAGES: int = 3

USER_AGENT: str = "riskability-source-api/1.0 (+splunk)"

# Profiles that cannot be collected directly via HTTPS GET JSON APIs.
UNSUPPORTED_PROFILES: Dict[str, str] = {
    "qualys": (
        "Direct HTTPS GET JSON collection is unsupported for profile 'qualys': "
        "Qualys VMDR host detection endpoints return XML and Qualys CSAM bulk "
        "inventory endpoints require HTTP POST with a non-OAuth2 token flow. "
        "Use file or Splunk index transport instead."
    ),
    "osquery": (
        "Direct HTTPS GET JSON collection is unsupported for profile 'osquery': "
        "osquery is a local endpoint agent without a pull REST API. "
        "Use file or Splunk index transport, or profile 'generic' for a custom JSON service."
    ),
    "cim_inventory": (
        "Profile 'cim_inventory' is a Splunk CIM data model and requires Splunk "
        "index transport rather than direct vendor API collection."
    ),
    "cim_ports": (
        "Profile 'cim_ports' is a Splunk CIM data model and requires Splunk "
        "index transport rather than direct vendor API collection."
    ),
    "cim_network": (
        "Profile 'cim_network' is a Splunk CIM data model and requires Splunk "
        "index transport rather than direct vendor API collection."
    ),
    "cim_vulnerabilities": (
        "Profile 'cim_vulnerabilities' is a Splunk CIM data model and requires Splunk "
        "index transport rather than direct vendor API collection."
    ),
}

# Vendor presets for supported direct HTTPS GET JSON profiles.
VENDOR_PRESETS: Dict[str, Dict[str, Any]] = {
    "generic": {
        "records_path": "",
        "limit_param": "limit",
        "offset_param": "offset",
        "page_param": "page",
        "cursor_field": "",
        "cursor_param": "",
        "single_document": False,
        "odata": False,
        "tanium_reader": False,
    },
    "defender": {
        "records_path": "value",
        "limit_param": "$top",
        "offset_param": "$skip",
        "page_param": "",
        "cursor_field": "",
        "cursor_param": "",
        "single_document": False,
        "odata": True,
        "tanium_reader": False,
    },
    "intune": {
        "records_path": "value",
        "limit_param": "$top",
        "offset_param": "$skip",
        "page_param": "",
        "cursor_field": "",
        "cursor_param": "",
        "single_document": False,
        "odata": True,
        "tanium_reader": False,
    },
    "sccm": {
        "records_path": "value",
        "limit_param": "$top",
        "offset_param": "$skip",
        "page_param": "",
        "cursor_field": "",
        "cursor_param": "",
        "single_document": False,
        "odata": True,
        "tanium_reader": False,
    },
    "servicenow": {
        "records_path": "result",
        "limit_param": "sysparm_limit",
        "offset_param": "sysparm_offset",
        "page_param": "",
        "cursor_field": "",
        "cursor_param": "",
        "single_document": False,
        "odata": False,
        "tanium_reader": False,
    },
    "crowdstrike": {
        "records_path": "resources",
        "limit_param": "limit",
        "offset_param": "offset",
        "page_param": "",
        "cursor_field": "meta.pagination.after",
        "cursor_param": "after",
        "single_document": False,
        "odata": False,
        "tanium_reader": False,
    },
    "tanium": {
        "records_path": "data",
        "limit_param": "limit",
        "offset_param": "offset",
        "page_param": "",
        "cursor_field": "meta.nextAssetId",
        "cursor_param": "minimumAssetId",
        "single_document": False,
        "odata": False,
        "tanium_reader": True,
    },
    "tenable": {
        "records_path": "",
        "limit_param": "limit",
        "offset_param": "offset",
        "page_param": "",
        "cursor_field": "",
        "cursor_param": "",
        "single_document": False,
        "odata": False,
        "tanium_reader": False,
    },
    "cyclonedx": {
        "records_path": "",
        "limit_param": "",
        "offset_param": "",
        "page_param": "",
        "cursor_field": "",
        "cursor_param": "",
        "single_document": True,
        "odata": False,
        "tanium_reader": False,
    },
    "spdx": {
        "records_path": "",
        "limit_param": "",
        "offset_param": "",
        "page_param": "",
        "cursor_field": "",
        "cursor_param": "",
        "single_document": True,
        "odata": False,
        "tanium_reader": False,
    },
    "swinv": {
        "records_path": "",
        "limit_param": "limit",
        "offset_param": "offset",
        "page_param": "page",
        "cursor_field": "",
        "cursor_param": "",
        "single_document": False,
        "odata": False,
        "tanium_reader": False,
    },
}

# ---------------------------------------------------------------------------
# Internal validation tables
# ---------------------------------------------------------------------------

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,127}$")
_PARAM_NAME_RE = re.compile(r"^[A-Za-z0-9_.$@:-]{1,128}$")
_WS_RE = re.compile(r"\s")

# Transport, framing, proxy, identity, and protocol headers that must NEVER be
# set via api_headers OR via auth_type="header".
_RESERVED_TRANSPORT_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
        "content-type",
        "content-encoding",
        "accept-encoding",
        "expect",
        "range",
        "cookie",
        "set-cookie",
        "origin",
        "referer",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "via",
        "authorization",
        "x-apikeys",
        "user-agent",
    }
)

# Credential-bearing header names forbidden inside non-secret api_headers
# (use auth_type="header" + Splunk secret storage instead).
_RESERVED_SECRET_HEADERS = frozenset(
    {
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-access-token",
        "session",
        "x-session-token",
        "x-secret-key",
        "x-token",
        "private-token",
        "x-cs-token",
    }
)

# Cloud metadata hostnames always blocked.
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)

_AWS_IPV6_IMDS = ipaddress.ip_address("fd00:ec2::254")

# Test-only internal switch; never exposed through cfg.
_ALLOW_LOOPBACK_FOR_TESTS: bool = False

# Indirections for deterministic unit testing without real sleeps or mocks of stdlib globals.
_sleep = time.sleep
_monotonic = time.monotonic

# JSON metadata / pagination keys.
_JSON_NEXT_LINK_KEYS: Tuple[str, ...] = (
    "@odata.nextLink",
    "odata.nextLink",
    "nextLink",
    "next_link",
    "next_url",
    "nextUrl",
    "next_page",
    "nextPage",
    "next_href",
    "nextHref",
    "more_url",
    "moreUrl",
)

_JSON_CURSOR_KEYS = frozenset(
    {
        "next_cursor",
        "nextcursor",
        "next_token",
        "nexttoken",
        "next_page_token",
        "nextpagetoken",
        "continuation_token",
        "continuationtoken",
        "scroll_id",
        "scrollid",
        "resume_token",
        "resumetoken",
    }
)

_WRAPPER_CURSOR_KEYS = frozenset({"after", "cursor"})

_CONTINUATION_BOOL_KEYS = frozenset(
    {
        "has_more",
        "hasmore",
        "has_next",
        "hasnext",
        "has_next_page",
        "hasnextpage",
        "more_available",
        "moreavailable",
        "more_records",
        "morerecords",
        "more_results",
        "moreresults",
    }
)

_HARD_TRUNCATION_BOOL_KEYS = frozenset(
    {
        "truncated",
        "is_truncated",
        "istruncated",
        "partial",
        "is_partial",
        "ispartial",
        "incomplete",
        "is_incomplete",
        "isincomplete",
        "overflow",
        "limit_reached",
        "limitreached",
    }
)

_HARD_COMPLETE_BOOL_KEYS = frozenset(
    {
        "complete",
        "is_complete",
        "iscomplete",
        "finished",
        "is_finished",
        "isfinished",
    }
)

_TOTAL_COUNT_KEYS = frozenset(
    {
        "@odata.count",
        "odata.count",
        "total",
        "total_count",
        "totalcount",
        "total_results",
        "totalresults",
        "total_records",
        "totalrecords",
        "total_items",
        "totalitems",
        "total_hits",
        "totalhits",
        "recordstotal",
        "numfound",
    }
)

_TOTAL_PAGES_KEYS = frozenset(
    {
        "total_pages",
        "totalpages",
        "page_count",
        "pagecount",
        "pages",
    }
)

_BAD_STATUSES = frozenset(
    {
        "partial",
        "incomplete",
        "truncated",
        "running",
        "processing",
        "queued",
        "pending",
        "in_progress",
        "error",
        "failed",
        "cancelled",
        "canceled",
    }
)

_METADATA_CONTAINERS: Tuple[str, ...] = (
    "meta",
    "pagination",
    "paging",
    "page_info",
    "pageInfo",
    "links",
    "_links",
    "result_info",
    "resultInfo",
    "batch",
    "scan",
    "header",
    "response",
)

_NESTED_LIST_CANDIDATES: Tuple[Tuple[str, str], ...] = (
    ("d", "results"),
    ("response", "data"),
    ("response", "results"),
    ("response", "items"),
    ("response", "records"),
    ("response", "assets"),
    ("data", "items"),
    ("data", "records"),
    ("data", "results"),
    ("data", "rows"),
    ("result", "records"),
    ("result", "items"),
)

_TOP_LIST_KEYS: Tuple[str, ...] = (
    "value",
    "resources",
    "result",
    "results",
    "items",
    "records",
    "data",
    "rows",
    "assets",
    "devices",
    "hosts",
    "endpoints",
    "applications",
    "software",
    "packages",
    "findings",
    "vulnerabilities",
    "detections",
    "events",
    "entries",
    "list",
)

_COMMON_LIMIT_PARAMS = frozenset(
    {
        "limit",
        "$top",
        "pagesize",
        "page_size",
        "sysparm_limit",
        "per_page",
        "perpage",
        "count",
    }
)

_SNAPSHOT_FORBIDDEN_OFFSET_PARAMS = frozenset(
    {"offset", "sysparm_offset", "$skip", "skip", "start", "start_index"}
)

_SNAPSHOT_FORBIDDEN_PAGE_PARAMS = frozenset(
    {"page", "page_number", "pagenumber", "p"}
)

_SNAPSHOT_FORBIDDEN_CURSOR_PARAMS = frozenset(
    {
        "after",
        "cursor",
        "$skiptoken",
        "skiptoken",
        "next_token",
        "page_token",
        "continuation_token",
        "scroll_id",
        "resume_token",
    }
)


# ---------------------------------------------------------------------------
# Secret scrubbing and URL / IP safety helpers
# ---------------------------------------------------------------------------

def _scrub_secrets(message: str, secrets: Sequence[str]) -> str:
    """Defense-in-depth removal of secret values from any error string."""
    out = str(message)
    for sec in secrets:
        if sec and len(sec) >= 4:
            out = out.replace(sec, "[REDACTED]")
    return out


def _safe_url_label(url: str) -> str:
    """Return scheme://host[:port]/path without query string or credentials."""
    try:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path or "/"
        return f"{parsed.scheme}://{host}{port}{path}"
    except Exception:
        return "<invalid-url>"


def _validate_ip_address(ip: ipaddress._BaseAddress, label: str) -> None:
    """Reject loopback, link-local, unspecified, multicast, and cloud metadata IPs.

    Allows internal enterprise private addresses (RFC 1918 and IPv6 ULA except
    the AWS IPv6 IMDS endpoint) so Search Heads can query on-prem enterprise
    HTTPS APIs with TLS verification.
    """
    candidates: List[ipaddress._BaseAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        candidates.append(ip.ipv4_mapped)

    for addr in candidates:
        if addr.is_unspecified:
            raise ValueError(f"{label} cannot target an unspecified address")
        if addr.is_multicast:
            raise ValueError(f"{label} cannot target a multicast address")
        if addr.is_link_local:
            raise ValueError(f"{label} cannot target a link-local or cloud metadata address")
        if addr == _AWS_IPV6_IMDS:
            raise ValueError(f"{label} cannot target a cloud metadata address")
        if addr.is_loopback and not _ALLOW_LOOPBACK_FOR_TESTS:
            raise ValueError(f"{label} cannot target a loopback address")


def _validate_hostname(hostname: str, label: str) -> str:
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"{label} must include a hostname")
    if len(host) > 253:
        raise ValueError(f"{label} hostname is too long")
    if _CONTROL_RE.search(host) or _WS_RE.search(host):
        raise ValueError(f"{label} hostname contains invalid characters")

    # Check if IP literal (IPv4 or IPv6).
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        _validate_ip_address(ip, label)
        return str(ip)

    if host in _BLOCKED_HOSTNAMES or host.endswith(".localhost"):
        if not (_ALLOW_LOOPBACK_FOR_TESTS and (host == "localhost" or host.endswith(".localhost"))):
            raise ValueError(f"{label} cannot target reserved host {host!r}")

    # Basic DNS label check.
    for part in host.split("."):
        if not part or len(part) > 63:
            raise ValueError(f"{label} contains an invalid DNS label")
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", part):
            raise ValueError(f"{label} contains an invalid hostname")
    return host


def _origin_of(parsed: urllib.parse.SplitResult) -> Tuple[str, str, int]:
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        pass
    port = parsed.port if parsed.port is not None else 443
    return (scheme, host, port)


def _validate_https_url(raw_url: Any, label: str) -> Tuple[str, urllib.parse.SplitResult, Tuple[str, str, int]]:
    if not isinstance(raw_url, str):
        raise ValueError(f"{label} must be a string")
    if _CONTROL_RE.search(raw_url):
        raise ValueError(f"{label} must not contain control characters")
    url = raw_url.strip()
    if not url:
        raise ValueError(f"{label} is required")
    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"{label} exceeds maximum length ({MAX_URL_LENGTH})")
    if _WS_RE.search(url):
        raise ValueError(f"{label} must not contain whitespace or control characters")

    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"{label} must use https://")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"{label} must not embed credentials in the URL")
    if parsed.fragment:
        raise ValueError(f"{label} must not include a URL fragment")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError(f"{label} contains an invalid port") from None
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"{label} port must be between 1 and 65535")

    _validate_hostname(parsed.hostname or "", label)
    return url, parsed, _origin_of(parsed)


def _validate_dot_path(value: Any, label: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if _CONTROL_RE.search(value):
        raise ValueError(f"Invalid {label}")
    path = value.strip()
    if not path:
        return ""
    if len(path) > MAX_DOT_PATH_LENGTH:
        raise ValueError(f"Invalid {label}")
    segments = path.split(".")
    if len(segments) > MAX_DOT_PATH_SEGMENTS or any(not seg.strip() for seg in segments):
        raise ValueError(f"{label} must be a valid dot-separated path without empty segments")
    return path


def _validate_param_name(value: Any, label: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if _CONTROL_RE.search(value):
        raise ValueError(f"Invalid query parameter name for {label}")
    name = value.strip()
    if not name:
        return ""
    if not _PARAM_NAME_RE.fullmatch(name):
        raise ValueError(f"Invalid query parameter name for {label}")
    return name


def _validate_page_size(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ValueError("page_size must be an integer between 1 and 10000")
    if isinstance(value, int):
        num = value
    elif isinstance(value, str) and re.fullmatch(r"\s*\d{1,6}\s*", value):
        num = int(value.strip())
    else:
        raise ValueError("page_size must be an integer between 1 and 10000")
    if not (1 <= num <= MAX_PAGE_SIZE):
        raise ValueError(f"page_size must be between 1 and {MAX_PAGE_SIZE}")
    return num


def _validate_api_headers(
    raw_headers: Any,
    custom_auth_header: str = "",
) -> Dict[str, str]:
    if raw_headers is None:
        return {}
    if not isinstance(raw_headers, Mapping):
        raise ValueError("api_headers must be a JSON object mapping header names to string values")
    if len(raw_headers) > MAX_HEADERS:
        raise ValueError(f"api_headers cannot contain more than {MAX_HEADERS} headers")

    custom_lower = custom_auth_header.lower()
    seen_lower: Set[str] = set()
    cleaned: Dict[str, str] = {}
    for k, v in raw_headers.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError("api_headers keys and values must be strings")
        if _CONTROL_RE.search(k):
            raise ValueError(f"Invalid HTTP header name in api_headers: {k!r}")
        name = k.strip()
        if not _HEADER_NAME_RE.fullmatch(name):
            raise ValueError(f"Invalid HTTP header name in api_headers: {k!r}")
        low = name.lower()
        if low in seen_lower:
            raise ValueError(f"Duplicate HTTP header in api_headers: {name!r}")
        seen_lower.add(low)
        if low in _RESERVED_TRANSPORT_HEADERS:
            raise ValueError(f"Reserved HTTP header {name!r} is not allowed in api_headers")
        if low in _RESERVED_SECRET_HEADERS:
            raise ValueError(
                f"Credential header {name!r} is not allowed in non-secret api_headers; "
                "use auth_type='header' with password storage instead"
            )
        if custom_lower and low == custom_lower:
            raise ValueError(
                f"Header {name!r} collides with the custom auth header configured in username"
            )
        if _CONTROL_RE.search(v):
            raise ValueError(f"Invalid HTTP header value for {name!r}")
        val = v.strip()
        if len(val) > MAX_HEADER_VALUE_LENGTH:
            raise ValueError(f"Invalid HTTP header value for {name!r}")
        cleaned[name] = val
    return cleaned


def _query_map(parsed: urllib.parse.SplitResult) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        out.setdefault(k.lower(), []).append(v)
    return out


def _validate_vendor_url(
    profile: str,
    parsed: urllib.parse.SplitResult,
    snapshot: bool,
) -> None:
    path_low = (parsed.path or "").lower().rstrip("/")
    qmap = _query_map(parsed)

    if profile == "defender":
        for bad in (
            "/softwareinventoryexport",
            "/softwareinventorymissingcpeexport",
            "/softwareinventoryexportfiles",
        ):
            if path_low.endswith(bad) or (bad + "/") in (path_low + "/"):
                raise ValueError(
                    "Defender file-export endpoints return external Azure Storage SAS URLs "
                    "and are not supported by direct JSON GET collection. Use "
                    "/api/machines/SoftwareInventoryByMachine, "
                    "/api/machines/SoftwareInventoryMissingCpeByMachine, "
                    "/api/machines, or /api/vulnerabilities/machinesVulnerabilities."
                )

    elif profile == "intune":
        if "/exportjobs" in path_low:
            raise ValueError(
                "Intune /exportJobs requires an asynchronous POST, polling, and ZIP/CSV download "
                "from external storage. Use Microsoft Graph OData GET endpoints (such as "
                "/v1.0/deviceManagement/managedDevices) or ingest AppInvRawData via file transport."
            )

    elif profile == "servicenow":
        disp_vals = [v.strip().lower() for v in qmap.get("sysparm_display_value", [])]
        if any(v == "true" for v in disp_vals):
            raise ValueError(
                "ServiceNow URLs with sysparm_display_value=true replace durable sys_id "
                "references with mutable hostnames and are rejected. Use "
                "sysparm_display_value=all or sysparm_display_value=false."
            )

    elif profile == "crowdstrike":
        if "/queries/" in path_low:
            raise ValueError(
                "CrowdStrike /queries/ endpoints return string ID lists rather than entity "
                "objects. Use a combined endpoint such as /discover/combined/applications/v1 "
                "or /discover/combined/hosts/v1."
            )

    elif profile == "tanium":
        if "/graphql" in path_low:
            raise ValueError(
                "Tanium Gateway GraphQL requires HTTP POST and is not supported by direct GET "
                "collection. Use the Tanium Asset REST API v1 GET endpoint "
                "(for example /plugin/products/asset/v1/assets)."
            )

    elif profile == "tenable":
        is_export = bool(
            re.search(r"/(?:vulns|assets)(?:/v\d+)?/export(?:/|$)", path_low)
        )
        if is_export:
            if "/chunks/" in path_low:
                if snapshot:
                    raise ValueError(
                        "A single Tenable export chunk URL cannot verify full-fleet snapshot "
                        "completeness. Set snapshot=False for single-chunk ingestion or ingest "
                        "the completed export via file transport."
                    )
            else:
                raise ValueError(
                    "Tenable bulk export endpoints (/vulns/export, /assets/export, "
                    "/assets/v2/export) require asynchronous POST job creation, status polling, "
                    "and multi-chunk downloads. Use a synchronous Tenable GET endpoint (such as "
                    "GET /assets for small fleets under the 5,000-asset API cap) or export via "
                    "file transport."
                )


def _validate_snapshot_initial_params(
    parsed: urllib.parse.SplitResult,
    offset_param: str,
    page_param: str,
    cursor_param: str,
    tanium_reader: bool,
) -> None:
    qmap = _query_map(parsed)

    offset_keys = set(_SNAPSHOT_FORBIDDEN_OFFSET_PARAMS)
    if offset_param:
        offset_keys.add(offset_param.lower())
    for key in offset_keys:
        for val in qmap.get(key, []):
            val_s = val.strip()
            if val_s and val_s != "0":
                raise ValueError(
                    f"A full snapshot cannot start at a non-zero offset ({key}={val_s!r})"
                )

    page_keys = set(_SNAPSHOT_FORBIDDEN_PAGE_PARAMS)
    if page_param:
        page_keys.add(page_param.lower())
    for key in page_keys:
        for val in qmap.get(key, []):
            val_s = val.strip()
            if val_s and val_s != "1":
                raise ValueError(
                    f"A full snapshot must start at page 1 ({key}={val_s!r})"
                )

    cursor_keys = set(_SNAPSHOT_FORBIDDEN_CURSOR_PARAMS)
    if cursor_param:
        cursor_keys.add(cursor_param.lower())
    for key in cursor_keys:
        for val in qmap.get(key, []):
            val_s = val.strip()
            if not val_s:
                continue
            if tanium_reader and key == "minimumassetid" and val_s in ("0", "1"):
                continue
            raise ValueError(
                f"A full snapshot cannot start mid-stream with pagination cursor {key!r}"
            )


def _normalize_config(cfg: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate and normalize flat API configuration without mutating cfg."""
    if not isinstance(cfg, Mapping):
        raise ValueError("API configuration must be a mapping")

    raw_profile = cfg.get("profile")
    if not isinstance(raw_profile, str) or not raw_profile.strip():
        raise ValueError("profile is required")
    profile = raw_profile.strip()
    if profile not in adapters.PROFILES:
        raise ValueError(f"Unknown adapter profile {profile!r}")
    if profile in UNSUPPORTED_PROFILES:
        raise ValueError(UNSUPPORTED_PROFILES[profile])
    if profile not in VENDOR_PRESETS:
        raise ValueError(f"Direct API collection is not supported for profile {profile!r}")

    preset = VENDOR_PRESETS[profile]

    url, parsed_url, origin = _validate_https_url(cfg.get("url"), "url")

    raw_auth = cfg.get("auth_type")
    if raw_auth is None or raw_auth == "":
        auth_type = "none"
    elif isinstance(raw_auth, str):
        auth_type = raw_auth.strip().lower()
    else:
        raise ValueError("auth_type must be a string")
    if auth_type not in AUTH_TYPES:
        raise ValueError(
            f"auth_type must be one of: {', '.join(AUTH_TYPES)}"
        )

    raw_username = cfg.get("username")
    if raw_username is None:
        username = ""
    elif isinstance(raw_username, str):
        if _CONTROL_RE.search(raw_username):
            raise ValueError("username contains invalid characters or exceeds 256 characters")
        username = raw_username.strip()
    else:
        raise ValueError("username must be a string")
    if len(username) > 256:
        raise ValueError("username contains invalid characters or exceeds 256 characters")

    raw_token_url = cfg.get("token_url")
    if raw_token_url is None:
        token_url = ""
    elif isinstance(raw_token_url, str):
        if _CONTROL_RE.search(raw_token_url):
            raise ValueError("token_url must not contain control characters")
        token_url = raw_token_url.strip()
    else:
        raise ValueError("token_url must be a string")

    raw_scope = cfg.get("scope_oauth")
    if raw_scope is None:
        scope_oauth = ""
    elif isinstance(raw_scope, str):
        if _CONTROL_RE.search(raw_scope):
            raise ValueError("scope_oauth contains invalid characters or exceeds 1024 characters")
        scope_oauth = raw_scope.strip()
    else:
        raise ValueError("scope_oauth must be a string")
    if len(scope_oauth) > 1024:
        raise ValueError("scope_oauth contains invalid characters or exceeds 1024 characters")

    # Auth-type specific rules.
    custom_auth_header = ""
    if auth_type == "basic":
        if not username:
            raise ValueError("basic authentication requires username")
        if ":" in username:
            raise ValueError("basic authentication username must not contain ':'")
    elif auth_type == "oauth2":
        if not username:
            raise ValueError("oauth2 authentication requires username (client ID)")
        if not token_url:
            raise ValueError("oauth2 authentication requires token_url")
        token_url, _, _ = _validate_https_url(token_url, "token_url")
    elif auth_type == "header":
        if not username:
            raise ValueError("header authentication requires username (custom header name)")
        if not _HEADER_NAME_RE.fullmatch(username):
            raise ValueError(f"Invalid custom auth header name {username!r}")
        if username.lower() in _RESERVED_TRANSPORT_HEADERS:
            raise ValueError(
                f"Reserved HTTP header {username!r} cannot be used with auth_type='header'"
            )
        custom_auth_header = username
    elif auth_type == "tenable":
        if not username:
            raise ValueError("tenable authentication requires username (Tenable access key)")
        if ";" in username or _WS_RE.search(username):
            raise ValueError("Tenable access key must not contain ';' or whitespace")

    if auth_type != "oauth2":
        if token_url:
            raise ValueError("token_url is only valid when auth_type is 'oauth2'")
        if scope_oauth:
            raise ValueError("scope_oauth is only valid when auth_type is 'oauth2'")

    raw_pagination = cfg.get("pagination")
    if raw_pagination is None or raw_pagination == "":
        pagination = "auto"
    elif isinstance(raw_pagination, str):
        pagination = raw_pagination.strip().lower()
    else:
        raise ValueError("pagination must be a string")
    if pagination not in PAGINATION_MODES:
        raise ValueError(
            f"pagination must be one of: {', '.join(PAGINATION_MODES)}"
        )

    if preset["single_document"] and pagination not in ("none", "auto"):
        raise ValueError(
            f"Profile {profile!r} expects a single JSON SBOM document; "
            f"pagination={pagination!r} is unsupported (use 'none' or 'auto')"
        )

    records_path = _validate_dot_path(cfg.get("records_path"), "records_path")
    page_size = _validate_page_size(cfg.get("page_size"))
    cursor_field = _validate_dot_path(cfg.get("cursor_field"), "cursor_field")
    cursor_param = _validate_param_name(cfg.get("cursor_param"), "cursor_param")
    offset_param = _validate_param_name(cfg.get("offset_param"), "offset_param")
    page_param = _validate_param_name(cfg.get("page_param"), "page_param")

    # Apply vendor preset defaults when cfg leaves fields empty.
    eff_records_path = records_path or preset["records_path"]
    eff_cursor_field = cursor_field or preset["cursor_field"]
    eff_cursor_param = cursor_param or preset["cursor_param"]
    eff_offset_param = offset_param or preset["offset_param"]
    eff_page_param = page_param or preset["page_param"]

    if pagination == "cursor":
        if not eff_cursor_field or not eff_cursor_param:
            raise ValueError(
                "pagination='cursor' requires both cursor_field and cursor_param"
            )
    elif pagination == "auto":
        if bool(cursor_field) != bool(cursor_param):
            if not (eff_cursor_field and eff_cursor_param):
                raise ValueError(
                    "Provide both cursor_field and cursor_param when configuring cursor pagination"
                )
    elif pagination == "offset":
        if not eff_offset_param:
            eff_offset_param = "offset"
    elif pagination == "page":
        if not eff_page_param:
            eff_page_param = "page"

    api_headers = _validate_api_headers(
        cfg.get("api_headers"), custom_auth_header=custom_auth_header
    )

    raw_snapshot = cfg.get("snapshot", False)
    if raw_snapshot is None:
        snapshot = False
    elif isinstance(raw_snapshot, bool):
        snapshot = raw_snapshot
    else:
        raise ValueError("snapshot must be a boolean")

    _validate_vendor_url(profile, parsed_url, snapshot)

    if snapshot:
        _validate_snapshot_initial_params(
            parsed_url,
            eff_offset_param,
            eff_page_param,
            eff_cursor_param,
            preset["tanium_reader"],
        )

    # Determine effective limit parameter name for this profile + URL.
    limit_param = preset["limit_param"]
    if profile == "defender" and "softwareinventory" in (parsed_url.path or "").lower():
        limit_param = "pagesize"

    return {
        "profile": profile,
        "preset": preset,
        "url": url,
        "parsed_url": parsed_url,
        "origin": origin,
        "auth_type": auth_type,
        "username": username,
        "token_url": token_url,
        "scope_oauth": scope_oauth,
        "pagination": pagination,
        "records_path": eff_records_path,
        "explicit_records_path": bool(records_path),
        "page_size": page_size,
        "limit_param": limit_param,
        "cursor_field": eff_cursor_field,
        "cursor_param": eff_cursor_param,
        "explicit_cursor": bool(cursor_field or cursor_param),
        "offset_param": eff_offset_param,
        "explicit_offset": bool(offset_param),
        "page_param": eff_page_param,
        "explicit_page": bool(page_param),
        "api_headers": api_headers,
        "snapshot": snapshot,
    }


def validate_api(cfg: Mapping[str, Any]) -> None:
    """Validate direct API source configuration.

    Returns ``None`` when valid or raises ``ValueError`` with a clear operator
    message when configuration is invalid, unsafe, or unsupported.
    """
    _normalize_config(cfg)


# ---------------------------------------------------------------------------
# TLS-verified, SSRF-safe, redirect-refusing HTTPS transport
# ---------------------------------------------------------------------------

def _create_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    # Splunk's embedded Python can use a separate set of roots from the OS.
    # This optional bundle is installed by the search-head operator only.
    import os
    home = os.environ.get("SPLUNK_HOME")
    if home:
        bundle = os.path.join(home, "etc", "auth", "riskability-sources-ca.pem")
        if os.path.isfile(bundle):
            try:
                ctx.load_verify_locations(cafile=bundle)
            except (OSError, ssl.SSLError):
                raise ValueError("Check the installed Riskability sources CA bundle") from None
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _SafeHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that validates all DNS-resolved IPs before connecting."""

    def connect(self) -> None:
        try:
            infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"DNS lookup failed for {self.host!r}: {exc}") from None

        if not infos:
            raise ValueError(f"DNS lookup returned no addresses for {self.host!r}")

        # Fail closed if ANY resolved address violates the IP policy (blocks DNS
        # rebinding and dual-record loopback/metadata bypasses).
        for _af, _st, _proto, _canon, sockaddr in infos:
            ip = ipaddress.ip_address(sockaddr[0])
            _validate_ip_address(ip, f"Resolved address for {self.host!r}")

        last_err: Optional[OSError] = None
        sock: Optional[socket.socket] = None
        for af, socktype, proto, _canon, sockaddr in infos:
            candidate: Optional[socket.socket] = None
            try:
                candidate = socket.socket(af, socktype, proto)
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:  # type: ignore[attr-defined]
                    candidate.settimeout(self.timeout)
                if self.source_address:
                    candidate.bind(self.source_address)
                candidate.connect(sockaddr)
                sock = candidate
                break
            except OSError as exc:
                last_err = exc
                if candidate is not None:
                    try:
                        candidate.close()
                    except OSError:
                        pass

        if sock is None:
            raise last_err if last_err is not None else OSError("Could not connect")

        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise


class _SafeHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(_SafeHTTPSConnection, req, context=self._context)


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse all 3xx redirects so credentials and origin checks cannot leak."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_opener(ctx: ssl.SSLContext) -> urllib.request.OpenerDirector:
    """Opener supporting HTTPS only, with no proxies, no file/ftp, no redirects."""
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler({}),
        _SafeHTTPSHandler(context=ctx),
        _NoRedirects(),
        urllib.request.HTTPErrorProcessor(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.UnknownHandler(),
    ):
        opener.add_handler(handler)
    return opener


def _read_bounded_stream(
    stream: Any,
    max_bytes: int,
    deadline: float,
    url_label: str,
    content_length_hdr: Optional[str] = None,
    content_encoding_hdr: Optional[str] = None,
) -> bytes:
    """Read an HTTP body with strict byte cap, deadline, truncation, and zip-bomb checks."""
    expected_cl: Optional[int] = None
    if content_length_hdr is not None and str(content_length_hdr).strip():
        cl_str = str(content_length_hdr).strip()
        if not re.fullmatch(r"\d{1,15}", cl_str):
            raise ValueError(f"{url_label} returned an invalid Content-Length header")
        expected_cl = int(cl_str)
        if expected_cl > max_bytes:
            raise ValueError(
                f"{url_label} declared Content-Length ({expected_cl} bytes) exceeding "
                f"the {max_bytes}-byte limit"
            )

    encoding = (content_encoding_hdr or "").strip().lower()
    if encoding in ("", "identity"):
        mode = "identity"
    elif encoding == "gzip":
        mode = "gzip"
    elif encoding == "deflate":
        mode = "deflate"
    else:
        raise ValueError(f"{url_label} returned unsupported Content-Encoding {encoding!r}")

    raw_chunks: List[bytes] = []
    raw_total = 0
    chunk_size = 65536
    while True:
        if _monotonic() > deadline:
            raise ValueError(f"Request to {url_label} exceeded total time limit")
        to_read = min(chunk_size, (max_bytes + 1) - raw_total)
        chunk = stream.read(to_read)
        if not chunk:
            break
        raw_chunks.append(chunk)
        raw_total += len(chunk)
        if raw_total > max_bytes:
            raise ValueError(
                f"{url_label} exceeded the {max_bytes}-byte response size limit"
            )

    if expected_cl is not None and raw_total != expected_cl:
        raise ValueError(
            f"{url_label} returned a truncated response ({raw_total} of {expected_cl} bytes)"
        )

    raw_bytes = b"".join(raw_chunks)
    if mode == "identity":
        return raw_bytes

    # Bounded decompression prevents gzip/deflate bombs.
    return _decompress_bounded(raw_bytes, mode, max_bytes, url_label)


def _decompress_bounded(data: bytes, mode: str, max_bytes: int, url_label: str) -> bytes:
    wbits = (16 + zlib.MAX_WBITS) if mode == "gzip" else zlib.MAX_WBITS
    try:
        return _zlib_decompress_capped(data, wbits, max_bytes, url_label)
    except zlib.error:
        if mode == "deflate":
            try:
                return _zlib_decompress_capped(data, -zlib.MAX_WBITS, max_bytes, url_label)
            except zlib.error as exc:
                raise ValueError(
                    f"{url_label} returned corrupt or truncated deflate payload ({exc})"
                ) from None
        raise ValueError(f"{url_label} returned corrupt or truncated {mode} payload") from None


def _zlib_decompress_capped(
    data: bytes, wbits: int, max_bytes: int, url_label: str
) -> bytes:
    decomp = zlib.decompressobj(wbits)
    out = decomp.decompress(data, max_bytes + 1)
    if len(out) > max_bytes or decomp.unconsumed_tail:
        raise ValueError(
            f"{url_label} decompressed payload exceeds the {max_bytes}-byte limit"
        )
    tail = decomp.flush(max_bytes + 1 - len(out))
    out += tail
    if len(out) > max_bytes:
        raise ValueError(
            f"{url_label} decompressed payload exceeds the {max_bytes}-byte limit"
        )
    if wbits > zlib.MAX_WBITS and not decomp.eof:
        raise ValueError(f"{url_label} returned a truncated gzip stream")
    return out


def _headers_get_all(headers: Any, name: str) -> List[str]:
    if headers is None:
        return []
    if hasattr(headers, "get_all"):
        vals = headers.get_all(name)
        return list(vals) if vals else []
    target = name.lower()
    out: List[str] = []
    if isinstance(headers, Mapping):
        for k, v in headers.items():
            if str(k).lower() == target:
                if isinstance(v, (list, tuple)):
                    out.extend(str(item) for item in v)
                else:
                    out.append(str(v))
    return out


def _headers_get_first(headers: Any, name: str) -> Optional[str]:
    vals = _headers_get_all(headers, name)
    return vals[0] if vals else None


def _parse_retry_after(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    s = value.strip()
    if re.fullmatch(r"\d{1,6}", s):
        return float(int(s))
    try:
        dt = email.utils.parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        delta = (dt - _dt.datetime.now(_dt.timezone.utc)).total_seconds()
        return max(0.0, delta)
    except Exception:
        return None


def _http_request(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    method: str,
    headers: Mapping[str, str],
    body: Optional[bytes],
    max_bytes: int,
    deadline: float,
    secrets: Sequence[str],
    allow_retry: bool = True,
) -> Tuple[int, Any, bytes]:
    """Execute one HTTPS request with retries on 429/503 only, no redirects."""
    url_label = _safe_url_label(url)
    attempt = 0
    while True:
        remaining = deadline - _monotonic()
        if remaining <= 0:
            raise ValueError(f"Request to {url_label} exceeded total time limit")
        timeout = min(DEFAULT_TIMEOUT_SECONDS, max(0.1, remaining))

        req = urllib.request.Request(url, data=body, method=method)
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("Accept-Encoding", "identity")
        has_accept = False
        for k, v in headers.items():
            if k.lower() == "accept":
                has_accept = True
            req.add_header(k, v)
        if not has_accept:
            req.add_header("Accept", "application/json")

        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", resp.getcode()))
                resp_headers = resp.headers
                cl = _headers_get_first(resp_headers, "Content-Length")
                ce = _headers_get_first(resp_headers, "Content-Encoding")
                payload = _read_bounded_stream(
                    resp,
                    max_bytes=max_bytes,
                    deadline=deadline,
                    url_label=url_label,
                    content_length_hdr=cl,
                    content_encoding_hdr=ce,
                )
                return status, resp_headers, payload
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            resp_headers = exc.headers
            try:
                exc.close()
            except Exception:
                pass
            if 300 <= code < 400:
                raise ValueError(
                    f"{url_label} returned HTTP {code} redirect; redirects are refused "
                    "to prevent credential and origin leakage"
                ) from None
            if allow_retry and code in (429, 503) and attempt < MAX_RETRIES:
                retry_after = _parse_retry_after(_headers_get_first(resp_headers, "Retry-After"))
                wait = retry_after if retry_after is not None else float(2**attempt)
                if wait > MAX_RETRY_AFTER_SECONDS:
                    raise ValueError(
                        f"{url_label} returned HTTP {code} with Retry-After ({wait:.1f}s) "
                        f"exceeding the {MAX_RETRY_AFTER_SECONDS:.0f}s cap"
                    ) from None
                if _monotonic() + wait >= deadline:
                    raise ValueError(
                        f"{url_label} returned HTTP {code} and retry wait exceeds total time limit"
                    ) from None
                _sleep(wait)
                attempt += 1
                continue
            raise ValueError(f"{url_label} returned HTTP {code}") from None
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise ValueError(
                    _scrub_secrets(
                        f"TLS certificate verification failed for {url_label}: {reason}",
                        secrets,
                    )
                ) from None
            if isinstance(reason, ssl.SSLError):
                raise ValueError(
                    _scrub_secrets(f"TLS handshake failed for {url_label}: {reason}", secrets)
                ) from None
            if isinstance(reason, ValueError):
                raise ValueError(_scrub_secrets(str(reason), secrets)) from None
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise ValueError(f"Request to {url_label} timed out") from None
            raise ValueError(
                _scrub_secrets(f"Could not reach {url_label}: {reason}", secrets)
            ) from None
        except (TimeoutError, socket.timeout):
            raise ValueError(f"Request to {url_label} timed out") from None
        except http.client.IncompleteRead:
            raise ValueError(
                f"{url_label} closed the connection mid-response (incomplete HTTP body)"
            ) from None
        except http.client.HTTPException as exc:
            raise ValueError(
                _scrub_secrets(f"HTTP protocol error from {url_label}: {exc}", secrets)
            ) from None
        except ValueError as exc:
            raise ValueError(_scrub_secrets(str(exc), secrets)) from None


# ---------------------------------------------------------------------------
# Authentication and OAuth2 client_credentials
# ---------------------------------------------------------------------------

def _validate_secret(auth_type: str, secret: Optional[str]) -> str:
    if auth_type == "none":
        if secret is not None and not isinstance(secret, str):
            raise ValueError("secret must be a string or None")
        return ""
    if not isinstance(secret, str) or not secret:
        raise ValueError(f"{auth_type} authentication requires a non-empty secret")
    if _CONTROL_RE.search(secret):
        raise ValueError("secret must not contain control characters or newlines")
    if auth_type == "tenable" and (";" in secret or _WS_RE.search(secret)):
        raise ValueError("Tenable secret key must not contain ';' or whitespace")
    return secret


def _request_oauth2_token(
    opener: urllib.request.OpenerDirector,
    token_url: str,
    client_id: str,
    client_secret: str,
    scope: str,
    deadline: float,
    secrets: List[str],
) -> Tuple[str, Optional[float]]:
    form: List[Tuple[str, str]] = [
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ]
    if scope:
        form.append(("scope", scope))
    body = urllib.parse.urlencode(form).encode("utf-8")
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    status, resp_headers, raw = _http_request(
        opener,
        token_url,
        method="POST",
        headers=headers,
        body=body,
        max_bytes=MAX_TOKEN_BYTES,
        deadline=deadline,
        secrets=secrets,
        allow_retry=True,
    )
    # RFC 6749 specifies 200 OK; CrowdStrike Falcon returns 201 Created.
    if status not in (200, 201):
        raise ValueError(
            f"OAuth2 token endpoint {_safe_url_label(token_url)} returned HTTP {status}"
        )

    _validate_json_content_type(resp_headers, _safe_url_label(token_url))
    doc = _decode_strict_json(raw, _safe_url_label(token_url))
    if not isinstance(doc, dict):
        raise ValueError("OAuth2 token response must be a JSON object")
    if doc.get("error") not in (None, "", False, {}, []):
        raise ValueError("OAuth2 token endpoint returned an error payload")
    errs = doc.get("errors")
    if isinstance(errs, list) and len(errs) > 0:
        raise ValueError("OAuth2 token endpoint returned non-empty errors")

    token = doc.get("access_token")
    if (
        not isinstance(token, str)
        or not token.strip()
        or len(token) > 16384
        or _CONTROL_RE.search(token)
    ):
        raise ValueError("OAuth2 token response did not contain a valid access_token")
    token = token.strip()
    secrets.append(token)

    token_type = doc.get("token_type")
    if token_type is not None:
        if not isinstance(token_type, str) or token_type.strip().lower() != "bearer":
            raise ValueError("OAuth2 token endpoint returned an unsupported token_type")

    expires_at: Optional[float] = None
    expires_in = doc.get("expires_in")
    if expires_in is not None and not isinstance(expires_in, bool):
        try:
            exp_sec = float(expires_in)
        except (TypeError, ValueError):
            exp_sec = 0.0
        if math.isfinite(exp_sec) and exp_sec > 0:
            # Refresh slightly ahead of expiry during long paginated fetches.
            margin = min(30.0, exp_sec / 4.0)
            expires_at = _monotonic() + max(1.0, exp_sec - margin)

    return token, expires_at


def _build_static_auth_headers(
    auth_type: str, username: str, secret: str, secrets: List[str]
) -> Dict[str, str]:
    if auth_type == "none":
        return {}
    if auth_type == "bearer":
        return {"Authorization": "Bearer " + secret}
    if auth_type == "basic":
        blob = base64.b64encode(f"{username}:{secret}".encode("utf-8")).decode("ascii")
        secrets.append(blob)
        return {"Authorization": "Basic " + blob}
    if auth_type == "header":
        return {username: secret}
    if auth_type == "tenable":
        header_val = f"accessKey={username}; secretKey={secret}"
        secrets.append(header_val)
        return {"X-ApiKeys": header_val}
    return {}


# ---------------------------------------------------------------------------
# Strict JSON decoding, RFC 8288 Link parsing, and envelope extraction
# ---------------------------------------------------------------------------

def _validate_json_content_type(headers: Any, url_label: str) -> None:
    ct = _headers_get_first(headers, "Content-Type")
    if not ct:
        return
    media = ct.split(";", 1)[0].strip().lower()
    if not media:
        return
    if media in ("text/html", "application/xhtml+xml", "application/xml", "text/xml") or media.endswith("+xml"):
        raise ValueError(f"{url_label} returned non-JSON Content-Type {media!r}")
    if (
        media == "application/json"
        or media == "text/json"
        or media.endswith("+json")
        or media == "application/octet-stream"
        or media == "text/plain"
    ):
        return
    raise ValueError(f"{url_label} returned unsupported Content-Type {media!r}")


def _decode_strict_json(raw: bytes, url_label: str) -> Any:
    if not raw:
        raise ValueError(f"{url_label} returned an empty response body")
    if b"\x00" in raw:
        raise ValueError(f"{url_label} returned NUL bytes in JSON payload")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{url_label} returned invalid UTF-8 response data") from None
    if text.startswith("\ufeff"):
        text = text[1:]
    stripped = text.strip()
    if not stripped:
        raise ValueError(f"{url_label} returned a blank response body")
    if adapters._looks_like_xml(stripped):
        raise ValueError(f"{url_label} returned XML or HTML instead of JSON")
    try:
        return adapters._loads_strict(stripped)
    except ValueError as exc:
        raise ValueError(f"{url_label} returned invalid JSON: {exc}") from None


def _parse_link_header_next(header_values: Sequence[str]) -> Optional[str]:
    """Parse RFC 8288 Link header(s) safely, preserving commas inside <...> URIs."""
    next_urls: List[str] = []
    for raw in header_values:
        if not raw or not raw.strip():
            continue
        i = 0
        n = len(raw)
        while i < n:
            while i < n and raw[i] in " \t,":
                i += 1
            if i >= n:
                break
            if raw[i] != "<":
                raise ValueError("Malformed HTTP Link header")
            end_uri = raw.find(">", i + 1)
            if end_uri < 0:
                raise ValueError("Malformed HTTP Link header (unterminated URI)")
            uri = raw[i + 1 : end_uri].strip()
            i = end_uri + 1

            # Parse parameters until next unquoted comma or end of string.
            params: Dict[str, str] = {}
            while i < n:
                while i < n and raw[i] in " \t":
                    i += 1
                if i >= n:
                    break
                if raw[i] == ",":
                    i += 1
                    break
                if raw[i] != ";":
                    raise ValueError("Malformed HTTP Link header parameter")
                i += 1
                while i < n and raw[i] in " \t":
                    i += 1
                eq = raw.find("=", i)
                if eq < 0:
                    raise ValueError("Malformed HTTP Link header parameter")
                pname = raw[i:eq].strip().lower()
                i = eq + 1
                while i < n and raw[i] in " \t":
                    i += 1
                if i < n and raw[i] == '"':
                    i += 1
                    chars: List[str] = []
                    closed = False
                    while i < n:
                        ch = raw[i]
                        if ch == "\\" and i + 1 < n:
                            chars.append(raw[i + 1])
                            i += 2
                        elif ch == '"':
                            closed = True
                            i += 1
                            break
                        else:
                            chars.append(ch)
                            i += 1
                    if not closed:
                        raise ValueError("Malformed HTTP Link header (unterminated quote)")
                    pval = "".join(chars)
                else:
                    start_v = i
                    while i < n and raw[i] not in ";,":
                        i += 1
                    pval = raw[start_v:i].strip()
                params[pname] = pval

            rels = {r.lower() for r in params.get("rel", "").split() if r}
            if "next" in rels and uri:
                next_urls.append(uri)

    if not next_urls:
        return None
    if len(set(next_urls)) > 1:
        raise ValueError("HTTP Link header contains conflicting rel='next' targets")
    return next_urls[0]


def _get_dot_path(doc: Any, dot_path: str) -> Tuple[bool, Any]:
    if not dot_path:
        return False, None
    if isinstance(doc, Mapping) and dot_path in doc:
        return True, doc[dot_path]
    cur = doc
    for seg in dot_path.split("."):
        if isinstance(cur, Mapping) and seg in cur:
            cur = cur[seg]
        else:
            return False, None
    return True, cur


def _validate_dict_list(items: Any, label: str) -> List[Dict[str, Any]]:
    if not isinstance(items, list):
        raise ValueError(f"Expected a JSON array of objects for {label}")
    out: List[Dict[str, Any]] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(
                f"Expected JSON object at {label}[{idx}], got {type(item).__name__}"
            )
        out.append(item)
    return out


def _as_bool_strict(val: Any) -> Optional[bool]:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _as_int_strict(val: Any) -> Optional[int]:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s and re.fullmatch(r"-?\d{1,30}", s):
            return int(s)
    return None


def _collect_metadata_blocks(doc: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    blocks: List[Mapping[str, Any]] = [doc]
    seen: Set[int] = {id(doc)}
    queue: List[Tuple[Mapping[str, Any], int]] = [(doc, 0)]
    while queue:
        cur, depth = queue.pop(0)
        if depth >= 3:
            continue
        for k, v in cur.items():
            if k in _METADATA_CONTAINERS and isinstance(v, Mapping) and id(v) not in seen:
                seen.add(id(v))
                blocks.append(v)
                queue.append((v, depth + 1))
    return blocks


def _check_response_errors_and_truncation(
    doc: Any,
    profile: str,
    is_single_doc: bool,
) -> Dict[str, Any]:
    """Inspect a parsed JSON response for errors, hard truncation, and pagination signals."""
    signals: Dict[str, Any] = {
        "json_next_link": None,
        "unhandled_cursor_key": None,
        "has_more": False,
        "end_of_reader": None,
        "total": None,
        "total_pages": None,
        "response_limit": None,
    }
    if not isinstance(doc, Mapping):
        return signals

    # Top-level API error checks.
    errors = doc.get("errors")
    if isinstance(errors, list) and len(errors) > 0:
        raise ValueError("API response contains a non-empty errors list")
    err = doc.get("error")
    if err not in (None, "", False, {}, []):
        raise ValueError("API response contains an error payload")

    # CycloneDX / swinv explicit incomplete scan flags.
    if is_single_doc or profile in ("cyclonedx", "swinv"):
        scan = doc.get("scan")
        if isinstance(scan, Mapping) and _as_bool_strict(scan.get("incomplete")) is True:
            raise ValueError("Incomplete swinv scan report rejected")
        meta = doc.get("metadata")
        if isinstance(meta, Mapping) and isinstance(meta.get("properties"), list):
            for prop in meta["properties"]:
                if isinstance(prop, Mapping):
                    pname = str(prop.get("name") or "").strip().lower()
                    pval = str(prop.get("value") or "").strip().lower()
                    if pname in ("swinv:scan:incomplete", "incomplete") and pval == "true":
                        raise ValueError("Incomplete SBOM scan rejected")

    blocks = _collect_metadata_blocks(doc)
    next_links: List[str] = []

    for block in blocks:
        # Bad job/export/wrapper statuses.
        for status_key in ("export_status", "batch_status", "job_status"):
            st = block.get(status_key)
            if isinstance(st, str) and st.strip().lower() in _BAD_STATUSES:
                raise ValueError(f"API response reported incomplete {status_key} {st!r}")
        if not is_single_doc and block is doc:
            st = block.get("status")
            if isinstance(st, str) and st.strip().lower() in _BAD_STATUSES:
                raise ValueError(f"API response reported error/incomplete status {st!r}")

        # Qualys-style warning object.
        warn = block.get("WARNING")
        if isinstance(warn, Mapping) and warn.get("URL"):
            raise ValueError("API response reported a truncated WARNING.URL")

        # Tanium Asset endOfReader signal.
        if "endOfReader" in block:
            eor = _as_bool_strict(block.get("endOfReader"))
            if eor is not None:
                signals["end_of_reader"] = eor

        # Check JSON next links.
        for key in _JSON_NEXT_LINK_KEYS:
            if key in block:
                val = block[key]
                if isinstance(val, str) and val.strip():
                    next_links.append(val.strip())
                elif isinstance(val, Mapping):
                    href = val.get("href")
                    if isinstance(href, str) and href.strip():
                        next_links.append(href.strip())

        # HAL / JSON:API style links.next / _links.next / pagination.next
        if block is not doc and "next" in block:
            val = block["next"]
            if isinstance(val, str) and val.strip():
                next_links.append(val.strip())
            elif isinstance(val, Mapping):
                href = val.get("href")
                if isinstance(href, str) and href.strip():
                    next_links.append(href.strip())

        for raw_key, val in block.items():
            low = raw_key.lower()

            if low in _HARD_TRUNCATION_BOOL_KEYS:
                if _as_bool_strict(val) is True:
                    raise ValueError(f"API response rejected because {raw_key!r} is true")

            if low in _HARD_COMPLETE_BOOL_KEYS:
                if _as_bool_strict(val) is False:
                    raise ValueError(f"API response rejected because {raw_key!r} is false")

            if low in _CONTINUATION_BOOL_KEYS:
                if _as_bool_strict(val) is True:
                    signals["has_more"] = True

            if not is_single_doc:
                if low in _TOTAL_COUNT_KEYS and val is not None:
                    tval = _as_int_strict(val)
                    if tval is None:
                        raise ValueError("The provider returned an invalid total count")
                    if tval is not None:
                        if signals["total"] is not None and signals["total"] != tval:
                            raise ValueError("The provider returned conflicting total counts")
                        if tval < 0:
                            raise ValueError(f"API response contained negative {raw_key}")
                        signals["total"] = tval

                if low in _TOTAL_PAGES_KEYS and val is not None:
                    pval = _as_int_strict(val)
                    if pval is not None:
                        if pval < 0:
                            raise ValueError(f"API response contained negative {raw_key}")
                        signals["total_pages"] = pval

                if low == "limit" and val is not None and signals["response_limit"] is None:
                    lval = _as_int_strict(val)
                    if lval is not None and lval > 0:
                        signals["response_limit"] = lval

                # Detect cursor keys in case auto mode has no cursor_param configured.
                if (
                    low in _JSON_CURSOR_KEYS
                    or (block is not doc and low in _WRAPPER_CURSOR_KEYS)
                ):
                    if isinstance(val, str) and val.strip():
                        signals["unhandled_cursor_key"] = raw_key
                    elif isinstance(val, int) and not isinstance(val, bool) and val > 0:
                        signals["unhandled_cursor_key"] = raw_key

    if next_links:
        if len(set(next_links)) > 1:
            raise ValueError("API response contains conflicting next-page link URLs")
        signals["json_next_link"] = next_links[0]

    return signals


_SERVICENOW_REF_FIELDS = frozenset(
    {
        "installed_on",
        "software",
        "publisher",
        "manufacturer",
        "vendor",
        "os",
        "operating_system",
        "model_id",
        "model_number",
    }
)


def _normalize_servicenow_row(row: Dict[str, Any]) -> Dict[str, Any]:
    """Unwrap ServiceNow sysparm_display_value=all scalar wrappers while preserving
    reference fields (installed_on, publisher, etc.) for source_adapters._adapt_servicenow."""
    out: Dict[str, Any] = {}
    for k, v in row.items():
        if (
            k not in _SERVICENOW_REF_FIELDS
            and isinstance(v, dict)
            and set(v.keys()) == {"value", "display_value"}
            and isinstance(v.get("value"), (str, int, float, type(None)))
        ):
            out[k] = v["value"]
        else:
            out[k] = v
    return out


def _extract_page_records(
    doc: Any,
    profile: str,
    records_path: str,
    explicit_records_path: bool,
    single_document_profile: bool,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Extract raw record dicts from one parsed JSON response.

    Returns ``(records, is_single_document)``.
    """
    if records_path:
        if not isinstance(doc, Mapping):
            # Tenable /chunks/{id} returns a top-level array; records_path is "" for tenable.
            raise ValueError(
                f"Expected a JSON object containing {records_path!r}, got {type(doc).__name__}"
            )
        found, val = _get_dot_path(doc, records_path)
        if not found:
            raise ValueError(f"Expected records array at {records_path!r}, but path was missing")
        rows = _validate_dict_list(val, records_path)
        if profile == "servicenow":
            rows = [_normalize_servicenow_row(r) for r in rows]
        return rows, False

    if isinstance(doc, list):
        if single_document_profile:
            raise ValueError(f"Profile {profile!r} expects a single JSON SBOM object, not an array")
        return _validate_dict_list(doc, "response"), False

    if not isinstance(doc, dict):
        raise ValueError(
            f"Top-level JSON value must be an object or array, got {type(doc).__name__}"
        )

    # Single structured SBOM or swinv scan report document.
    if profile == "cyclonedx":
        if not adapters._is_cyclonedx_doc(doc):
            raise ValueError("Response is not a valid CycloneDX JSON document")
        return [doc], True
    if profile == "spdx":
        if not adapters._is_spdx_doc(doc):
            raise ValueError("Response is not a valid SPDX JSON document")
        return [doc], True
    if profile == "swinv" and adapters._is_swinv_report_doc(doc):
        return [doc], True

    # Standard nested wrappers.
    for outer, inner in _NESTED_LIST_CANDIDATES:
        outer_val = doc.get(outer)
        if isinstance(outer_val, Mapping) and isinstance(outer_val.get(inner), list):
            return _validate_dict_list(outer_val[inner], f"{outer}.{inner}"), False

    # Top-level list keys.
    for key in _TOP_LIST_KEYS:
        val = doc.get(key)
        if isinstance(val, list):
            return _validate_dict_list(val, key), False

    if explicit_records_path:
        raise ValueError(f"Expected records array at {records_path!r}")
    raise ValueError(
        "Response JSON object contains no recognized records array; set records_path"
    )


# ---------------------------------------------------------------------------
# URL construction and same-origin validation for pagination
# ---------------------------------------------------------------------------

def _with_query_param(url: str, key: str, value: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    replaced = False
    new_pairs: List[Tuple[str, str]] = []
    for k, v in pairs:
        if k == key:
            if not replaced:
                new_pairs.append((key, value))
                replaced = True
        else:
            new_pairs.append((k, v))
    if not replaced:
        new_pairs.append((key, value))
    new_query = urllib.parse.urlencode(
        new_pairs, safe="$,:", quote_via=urllib.parse.quote
    )
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, new_query, "")
    )


def _resolve_and_verify_next_url(
    current_url: str,
    raw_next: str,
    expected_origin: Tuple[str, str, int],
) -> str:
    candidate = raw_next.strip()
    if not candidate:
        raise ValueError("Pagination next link is empty")
    if _CONTROL_RE.search(candidate) or _WS_RE.search(candidate):
        raise ValueError("Pagination next link contains whitespace or control characters")

    # Resolve relative references against the current page URL.
    resolved = urllib.parse.urljoin(current_url, candidate)
    resolved, _parsed, next_origin = _validate_https_url(resolved, "pagination next URL")
    if next_origin != expected_origin:
        raise ValueError(
            "Pagination next link points to a different origin and was refused to "
            "prevent credential leakage"
        )
    return resolved


def _extract_initial_int_param(
    parsed: urllib.parse.SplitResult, param_name: str, default: int
) -> int:
    if not param_name:
        return default
    for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if k == param_name:
            iv = _as_int_strict(v)
            if iv is None or iv < 0:
                raise ValueError(f"Initial query parameter {param_name!r} must be a non-negative integer")
            return iv
    return default


def _extract_url_page_size(
    parsed: urllib.parse.SplitResult, limit_param: str
) -> Optional[int]:
    q = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    for k, v in q:
        if (limit_param and k.lower() == limit_param.lower()) or k.lower() in _COMMON_LIMIT_PARAMS:
            iv = _as_int_strict(v)
            if iv is not None and iv > 0:
                return iv
    return None


def _page_digest(records: List[Dict[str, Any]]) -> str:
    canonical = json.dumps(records, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _parse_x_total_count(headers: Any) -> Optional[int]:
    raw = _headers_get_first(headers, "X-Total-Count")
    if raw is None or not raw.strip():
        return None
    val = _as_int_strict(raw)
    if val is None or val < 0:
        raise ValueError("API response contained an invalid X-Total-Count header")
    return val


# ---------------------------------------------------------------------------
# Public collection entry point
# ---------------------------------------------------------------------------

def fetch_api(cfg: Mapping[str, Any], secret: Optional[str] = None) -> List[Dict[str, Any]]:
    """Fetch raw JSON records from a validated vendor HTTPS GET endpoint.

    Parameters
    ----------
    cfg:
        Flat configuration mapping validated by :func:`validate_api`.
    secret:
        Optional plain-string credential kept in memory only and never logged
        or included in exceptions.

    Returns
    -------
    list of dict
        Raw record dicts ready for ``source_adapters.adapt(profile, row, mapping)``.
    """
    norm = _normalize_config(cfg)
    auth_type: str = norm["auth_type"]
    secret_str = _validate_secret(auth_type, secret)
    secrets: List[str] = [secret_str] if secret_str else []

    profile: str = norm["profile"]
    preset: Dict[str, Any] = norm["preset"]
    base_url: str = norm["url"]
    parsed_base: urllib.parse.SplitResult = norm["parsed_url"]
    origin: Tuple[str, str, int] = norm["origin"]
    pagination: str = norm["pagination"]
    records_path: str = norm["records_path"]
    explicit_records_path: bool = norm["explicit_records_path"]
    page_size: Optional[int] = norm["page_size"]
    limit_param: str = norm["limit_param"]
    cursor_field: str = norm["cursor_field"]
    cursor_param: str = norm["cursor_param"]
    offset_param: str = norm["offset_param"]
    page_param: str = norm["page_param"]
    api_headers: Dict[str, str] = dict(norm["api_headers"])
    snapshot: bool = norm["snapshot"]

    # Inject page_size on the initial URL if configured and not already present.
    url_page_size = _extract_url_page_size(parsed_base, limit_param)
    initial_url = base_url
    effective_page_size = url_page_size
    if page_size is not None and pagination != "none":
        if url_page_size is None and limit_param:
            initial_url = _with_query_param(initial_url, limit_param, str(page_size))
            effective_page_size = page_size
        elif url_page_size is not None:
            effective_page_size = url_page_size

    ctx = _create_ssl_context()
    opener = _build_opener(ctx)
    deadline = _monotonic() + MAX_TOTAL_SECONDS

    # Prepare authentication headers (token_url receives client_secret only;
    # data origin receives access_token / static auth only).
    token_expires_at: Optional[float] = None
    token_refreshes = 0
    if auth_type == "oauth2":
        access_token, token_expires_at = _request_oauth2_token(
            opener,
            norm["token_url"],
            norm["username"],
            secret_str,
            norm["scope_oauth"],
            deadline,
            secrets,
        )
        auth_headers = {"Authorization": "Bearer " + access_token}
    else:
        auth_headers = _build_static_auth_headers(
            auth_type, norm["username"], secret_str, secrets
        )

    current_url = initial_url
    current_offset = _extract_initial_int_param(parsed_base, offset_param, 0)
    current_page = _extract_initial_int_param(parsed_base, page_param, 1)

    all_records: List[Dict[str, Any]] = []
    seen_urls: Set[str] = set()
    seen_cursors: Set[str] = set()
    total_bytes = 0
    pages_fetched = 0
    empty_cursor_pages = 0
    prev_page_digest: Optional[str] = None
    prev_step_client_paged = False
    declared_total: Optional[int] = None
    declared_total_pages: Optional[int] = None

    # Determine whether initial URL already carried explicit offset/page query params
    # for auto-mode fallback.
    base_qmap = _query_map(parsed_base)
    has_initial_offset = bool(offset_param and offset_param.lower() in base_qmap)
    has_initial_page = bool(page_param and page_param.lower() in base_qmap)

    try:
        while True:
            if current_url in seen_urls:
                raise ValueError("Pagination loop detected: server repeated a previously fetched URL")
            seen_urls.add(current_url)

            # Refresh OAuth2 token ahead of expiry during long paginated runs.
            if (
                auth_type == "oauth2"
                and token_expires_at is not None
                and _monotonic() >= token_expires_at
            ):
                if token_refreshes >= MAX_TOKEN_REFRESHES:
                    raise ValueError("OAuth2 token refresh limit reached during pagination")
                access_token, token_expires_at = _request_oauth2_token(
                    opener,
                    norm["token_url"],
                    norm["username"],
                    secret_str,
                    norm["scope_oauth"],
                    deadline,
                    secrets,
                )
                auth_headers = {"Authorization": "Bearer " + access_token}
                token_refreshes += 1

            # Verify origin before sending credentials on EVERY request.
            _, _, req_origin = _validate_https_url(current_url, "request URL")
            if req_origin != origin:
                raise ValueError("Refusing to send credentials to a different origin")

            req_headers = dict(api_headers)
            req_headers.update(auth_headers)

            status, resp_headers, raw = _http_request(
                opener,
                current_url,
                method="GET",
                headers=req_headers,
                body=None,
                max_bytes=MAX_PAGE_BYTES,
                deadline=deadline,
                secrets=secrets,
                allow_retry=True,
            )

            # Reject partial content (206), empty (204), or any status other than 200.
            if status != 200:
                raise ValueError(
                    f"{_safe_url_label(current_url)} returned HTTP {status}; expected HTTP 200"
                )

            total_bytes += len(raw)
            if total_bytes > MAX_TOTAL_BYTES:
                raise ValueError(
                    f"Cumulative response size ({total_bytes} bytes) exceeded the "
                    f"{MAX_TOTAL_BYTES}-byte limit"
                )

            url_label = _safe_url_label(current_url)
            _validate_json_content_type(resp_headers, url_label)
            doc = _decode_strict_json(raw, url_label)

            page_records, is_single_doc = _extract_page_records(
                doc,
                profile=profile,
                records_path=records_path,
                explicit_records_path=explicit_records_path,
                single_document_profile=preset["single_document"],
            )
            signals = _check_response_errors_and_truncation(doc, profile, is_single_doc)

            if len(all_records) + len(page_records) > MAX_RECORDS:
                raise ValueError(
                    f"Record count exceeds maximum limit ({MAX_RECORDS}); filter or split by scope"
                )

            # Duplicate non-empty page guard for client-driven offset/page modes.
            if prev_step_client_paged and pages_fetched > 0 and page_records:
                digest = _page_digest(page_records)
                if digest == prev_page_digest:
                    raise ValueError(
                        "Server returned duplicate page content; pagination parameter may be ignored"
                    )
                prev_page_digest = digest
            elif page_records:
                prev_page_digest = _page_digest(page_records)

            all_records.extend(page_records)
            pages_fetched += 1

            # Track declared total (header X-Total-Count and/or JSON total count).
            hdr_total = _parse_x_total_count(resp_headers)
            body_total = signals["total"]
            if hdr_total is not None and body_total is not None and hdr_total != body_total:
                raise ValueError(
                    f"Conflicting total counts in response (X-Total-Count={hdr_total}, body={body_total})"
                )
            page_total = hdr_total if hdr_total is not None else body_total
            if page_total is not None:
                if declared_total is None:
                    declared_total = page_total
                elif snapshot and page_total != declared_total:
                    raise ValueError(
                        f"Declared total count changed during snapshot ({declared_total} -> {page_total})"
                    )
                else:
                    declared_total = page_total

            if signals["total_pages"] is not None:
                declared_total_pages = signals["total_pages"]

            if effective_page_size is None and signals["response_limit"] is not None:
                effective_page_size = signals["response_limit"]

            # Inspect HTTP Link header rel="next" and JSON next links.
            http_next = _parse_link_header_next(_headers_get_all(resp_headers, "Link"))
            json_next = signals["json_next_link"]
            if http_next and json_next:
                res_http = _resolve_and_verify_next_url(current_url, http_next, origin)
                res_json = _resolve_and_verify_next_url(current_url, json_next, origin)
                if res_http != res_json:
                    raise ValueError(
                        "Response contains conflicting HTTP Link and JSON next-page URLs"
                    )
                link_next = res_http
            elif http_next:
                link_next = _resolve_and_verify_next_url(current_url, http_next, origin)
            elif json_next:
                link_next = _resolve_and_verify_next_url(current_url, json_next, origin)
            else:
                link_next = None

            # Inspect configured/preset cursor value if applicable.
            cursor_val: Optional[str] = None
            if cursor_field and cursor_param and isinstance(doc, Mapping):
                found_c, raw_c = _get_dot_path(doc, cursor_field)
                if found_c and raw_c is not None and raw_c is not False:
                    if isinstance(raw_c, str):
                        if raw_c.strip():
                            cursor_val = raw_c.strip()
                    elif isinstance(raw_c, int) and not isinstance(raw_c, bool):
                        cursor_val = str(raw_c)
                    else:
                        raise ValueError(
                            f"Cursor field {cursor_field!r} must be a string or integer"
                        )

            # Tanium Asset reader explicit end-of-stream flag.
            end_of_reader = signals["end_of_reader"]
            if end_of_reader is True:
                cursor_val = None
                signals["unhandled_cursor_key"] = None
            elif end_of_reader is False and pagination in ("cursor", "auto") and cursor_param:
                if not cursor_val:
                    raise ValueError(
                        "Tanium response indicated endOfReader=false without a next cursor"
                    )

            # Decide next URL according to pagination mode.
            next_url: Optional[str] = None
            step_client_paged = False
            if is_single_doc or pagination == "none":
                # Fail closed if the server says there is more data.
                if link_next is not None:
                    raise ValueError(
                        "Response indicates additional pages (next link present) while pagination='none'"
                    )
                if cursor_val is not None:
                    raise ValueError(
                        "Response indicates additional pages (cursor present) while pagination='none'"
                    )
                if signals["unhandled_cursor_key"] is not None:
                    raise ValueError(
                        f"Response indicates pagination ({signals['unhandled_cursor_key']!r}) "
                        "while pagination='none'"
                    )
                if signals["has_more"] or end_of_reader is False:
                    raise ValueError(
                        "Response indicates more records are available while pagination='none'"
                    )
                if declared_total_pages is not None and declared_total_pages > 1:
                    raise ValueError(
                        f"Response declares {declared_total_pages} pages while pagination='none'"
                    )
                break

            elif pagination == "link":
                next_url = link_next
                if next_url is None and (signals["has_more"] or end_of_reader is False):
                    raise ValueError(
                        "Response indicated more records are available without a next link"
                    )

            elif pagination == "cursor":
                if cursor_val is not None:
                    if cursor_val in seen_cursors:
                        raise ValueError(
                            "Pagination loop detected: server repeated a previously seen cursor"
                        )
                    seen_cursors.add(cursor_val)
                    if not page_records:
                        empty_cursor_pages += 1
                        if empty_cursor_pages > MAX_EMPTY_CURSOR_PAGES:
                            raise ValueError(
                                "Pagination aborted after repeated empty pages with cursors"
                            )
                    else:
                        empty_cursor_pages = 0
                    next_url = _with_query_param(initial_url, cursor_param, cursor_val)
                elif signals["has_more"] or end_of_reader is False:
                    raise ValueError(
                        "Response indicated more records are available without a cursor"
                    )

            elif pagination == "offset":
                step_client_paged = True
                next_url, current_offset = _next_offset_url(
                    initial_url=initial_url,
                    offset_param=offset_param,
                    current_offset=current_offset,
                    page_count=len(page_records),
                    collected=len(all_records),
                    effective_page_size=effective_page_size,
                    declared_total=declared_total,
                    has_more=signals["has_more"],
                )

            elif pagination == "page":
                step_client_paged = True
                next_url, current_page = _next_page_url(
                    initial_url=initial_url,
                    page_param=page_param,
                    current_page=current_page,
                    page_count=len(page_records),
                    collected=len(all_records),
                    effective_page_size=effective_page_size,
                    declared_total=declared_total,
                    declared_total_pages=declared_total_pages,
                    has_more=signals["has_more"],
                )

            elif pagination == "auto":
                if link_next is not None:
                    next_url = link_next
                elif cursor_val is not None:
                    if cursor_val in seen_cursors:
                        raise ValueError(
                            "Pagination loop detected: server repeated a previously seen cursor"
                        )
                    seen_cursors.add(cursor_val)
                    if not page_records:
                        empty_cursor_pages += 1
                        if empty_cursor_pages > MAX_EMPTY_CURSOR_PAGES:
                            raise ValueError(
                                "Pagination aborted after repeated empty pages with cursors"
                            )
                    else:
                        empty_cursor_pages = 0
                    next_url = _with_query_param(initial_url, cursor_param, cursor_val)
                elif norm["explicit_offset"] or has_initial_offset:
                    step_client_paged = True
                    next_url, current_offset = _next_offset_url(
                        initial_url=initial_url,
                        offset_param=offset_param,
                        current_offset=current_offset,
                        page_count=len(page_records),
                        collected=len(all_records),
                        effective_page_size=effective_page_size,
                        declared_total=declared_total,
                        has_more=signals["has_more"],
                    )
                elif norm["explicit_page"] or has_initial_page:
                    step_client_paged = True
                    next_url, current_page = _next_page_url(
                        initial_url=initial_url,
                        page_param=page_param,
                        current_page=current_page,
                        page_count=len(page_records),
                        collected=len(all_records),
                        effective_page_size=effective_page_size,
                        declared_total=declared_total,
                        declared_total_pages=declared_total_pages,
                        has_more=signals["has_more"],
                    )
                else:
                    # Single-page termination in auto mode: fail closed on any unhandled pagination signal.
                    if signals["unhandled_cursor_key"] is not None:
                        raise ValueError(
                            f"Response requires cursor pagination ({signals['unhandled_cursor_key']!r}); "
                            "configure pagination='cursor', cursor_field, and cursor_param"
                        )
                    if signals["has_more"] or end_of_reader is False:
                        raise ValueError(
                            "Response indicated more records are available without a supported "
                            "pagination link or cursor"
                        )
                    if declared_total_pages is not None and declared_total_pages > pages_fetched:
                        raise ValueError(
                            f"Response declares {declared_total_pages} pages without next links; "
                            "configure pagination='page' and page_param"
                        )

            if next_url is None:
                break

            if pages_fetched >= MAX_PAGES:
                raise ValueError(
                    f"Pagination page limit ({MAX_PAGES}) reached before collection completed"
                )

            prev_step_client_paged = step_client_paged
            current_url = next_url

        # Final completeness validation against declared total counts.
        if declared_total is not None:
            if len(all_records) < declared_total:
                raise ValueError(
                    f"Incomplete API collection: received {len(all_records)} of "
                    f"{declared_total} declared records"
                )
            if snapshot and len(all_records) != declared_total:
                raise ValueError(
                    f"Snapshot count mismatch: received {len(all_records)} records but "
                    f"server declared {declared_total}"
                )

        if declared_total_pages is not None and pages_fetched < declared_total_pages:
            raise ValueError(
                f"Incomplete API collection: fetched {pages_fetched} of "
                f"{declared_total_pages} declared pages"
            )

        # A generic endpoint has no vendor contract for a terminal page.
        # Require independent evidence of completeness before absence can
        # retire records. Reject a capped Tenable fleet without a total too.
        if snapshot and profile == "generic" and declared_total is None and declared_total_pages is None:
            if not isinstance(doc, dict) or not any(
                _as_bool_strict(doc.get(k)) is True for k in ("complete", "is_complete")
            ):
                raise ValueError("A generic API snapshot needs a server total, total_pages or an explicit completion flag")
        if snapshot and profile == "tenable" and declared_total is None and len(all_records) >= 5000:
            raise ValueError("A capped Tenable result cannot establish snapshot completeness")
        return all_records

    except ValueError as exc:
        raise ValueError(_scrub_secrets(str(exc), secrets)) from None


def _next_offset_url(
    *,
    initial_url: str,
    offset_param: str,
    current_offset: int,
    page_count: int,
    collected: int,
    effective_page_size: Optional[int],
    declared_total: Optional[int],
    has_more: bool,
) -> Tuple[Optional[str], int]:
    if page_count == 0:
        if has_more or (declared_total is not None and collected < declared_total):
            raise ValueError(
                "Offset pagination received an empty page before declared completion"
            )
        return None, current_offset

    if declared_total is not None and collected >= declared_total and not has_more:
        return None, current_offset

    if effective_page_size is not None and page_count < effective_page_size:
        if not has_more and (declared_total is None or collected >= declared_total):
            return None, current_offset

    next_offset = current_offset + page_count
    return _with_query_param(initial_url, offset_param, str(next_offset)), next_offset


def _next_page_url(
    *,
    initial_url: str,
    page_param: str,
    current_page: int,
    page_count: int,
    collected: int,
    effective_page_size: Optional[int],
    declared_total: Optional[int],
    declared_total_pages: Optional[int],
    has_more: bool,
) -> Tuple[Optional[str], int]:
    if declared_total_pages is not None:
        if current_page >= declared_total_pages:
            if has_more:
                raise ValueError(
                    "Page pagination reached total_pages while has_more remained true"
                )
            return None, current_page
        if page_count == 0:
            raise ValueError(
                "Page pagination received an empty page before reaching total_pages"
            )
        next_page = current_page + 1
        return _with_query_param(initial_url, page_param, str(next_page)), next_page

    if page_count == 0:
        if has_more or (declared_total is not None and collected < declared_total):
            raise ValueError(
                "Page pagination received an empty page before declared completion"
            )
        return None, current_page

    if declared_total is not None and collected >= declared_total and not has_more:
        return None, current_page

    if effective_page_size is not None and page_count < effective_page_size:
        if not has_more and (declared_total is None or collected >= declared_total):
            return None, current_page

    next_page = current_page + 1
    return _with_query_param(initial_url, page_param, str(next_page)), next_page
