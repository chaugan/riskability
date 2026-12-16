"""Pure Python source adapters for normalizing external collector payloads.

Every adapter turns raw records from a customer's existing inventory, CMDB,
endpoint, SBOM, scanner, or CIM data source into Riskability's canonical
vocabulary without external dependencies or network calls.

Public API
----------
- ``PROFILES`` maps lowercase profile IDs to descriptive labels.
- ``parse_payload(text, format="auto")`` parses CSV, JSON, or NDJSON into raw
  record dicts while rejecting malformed, truncated, partial, or overflowing
  batches.
- ``adapt(profile, row, mapping=None)`` normalizes one raw record (or one
  structured document such as a CycloneDX/SPDX SBOM or swinv JSON report) into
  a list of canonical record dicts.
"""

from __future__ import annotations

import csv
import datetime as _dt
import io
import ipaddress
import json
import math
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from . import purl as purllib

# ---------------------------------------------------------------------------
# Public constants
# ---------------------------------------------------------------------------

PROFILES: Dict[str, str] = {
    "generic": "Generic field-mapped source",
    "defender": "Microsoft Defender for Endpoint software inventory and missing-CPE export",
    "intune": "Microsoft Intune AppInvRawData and managed devices",
    "sccm": "Microsoft Configuration Manager (SCCM/MECM) installed software and hardware inventory",
    "crowdstrike": "CrowdStrike Falcon Discover applications and hosts",
    "tanium": "Tanium Asset and Interact software, endpoints, and listeners",
    "servicenow": "ServiceNow CMDB computers and SAM software installations",
    "tenable": "Tenable Vulnerability Management and Security Center findings and assets",
    "qualys": "Qualys VMDR external findings and CSAM software inventory",
    "osquery": "osquery scheduled query results",
    "cyclonedx": "CycloneDX JSON SBOM",
    "spdx": "SPDX JSON SBOM",
    "cim_inventory": "Splunk CIM Inventory data model",
    "cim_ports": "Splunk CIM Endpoint.Ports data model",
    "cim_network": "Splunk CIM Network Traffic data model",
    "cim_vulnerabilities": "Splunk CIM Vulnerabilities data model",
    "swinv": "Riskability swinv pass-through",
}

CANONICAL_KINDS: Tuple[str, ...] = (
    "asset",
    "software",
    "listener",
    "address",
    "container",
    "library",
    "patch",
    "config",
    "flow",
    "external_finding",
    "heartbeat",
)

VALID_OPERATIONS: Tuple[str, ...] = ("upsert", "remove")

# Overflow and safety bounds enforced during payload parsing.
MAX_PAYLOAD_BYTES: int = 64 * 1024 * 1024
MAX_ROWS: int = 250_000
MAX_COLUMNS: int = 512
MAX_FIELD_LENGTH: int = 1_048_576
MAX_JSON_DEPTH: int = 64
MAX_INT_DIGITS: int = 30

# Epoch seconds bounds (year 1970 through year 2500).
_MIN_EPOCH_SECONDS: float = 0.0
_MAX_EPOCH_SECONDS: float = 16_725_225_600.0

# Firmware and export placeholders that must never be accepted as durable IDs.
_PLACEHOLDER_IDS = frozenset(
    {
        "",
        "none",
        "null",
        "nil",
        "n/a",
        "na",
        "unknown",
        "unspecified",
        "not specified",
        "not available",
        "default string",
        "to be filled by o.e.m.",
        "system serial number",
        "system product name",
        "chassis serial number",
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "00000000000000000000000000000000",
        "swinv:host",
        "-",
    }
)

_SPDX_NOASSERTION = frozenset({"noassertion", "none"})

_ISO8601_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})"
    r"(?:[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?"
    r"(?:([Zz])|([+-])(\d{2}):?(\d{2}))?)?$"
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_IANA_PROTOCOLS: Dict[str, str] = {
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "41": "ipv6",
    "47": "gre",
    "50": "esp",
    "51": "ah",
    "58": "icmpv6",
    "132": "sctp",
}

_ARCH_MAP: Dict[str, str] = {
    "x86_64": "amd64",
    "x64": "amd64",
    "amd64": "amd64",
    "64-bit": "amd64",
    "64bit": "amd64",
    "x64-based pc": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "arm64-based pc": "arm64",
    "i386": "386",
    "i486": "386",
    "i586": "386",
    "i686": "386",
    "x86": "386",
    "32-bit": "386",
    "32bit": "386",
    "x86-based pc": "386",
    "ppc64le": "ppc64le",
    "s390x": "s390x",
    "armv7l": "arm",
    "noarch": "noarch",
    "all": "all",
}

_PURL_TYPE_TO_ECOSYSTEM: Dict[str, str] = {
    "deb": "deb",
    "rpm": "rpm",
    "apk": "apk",
    "pypi": "python",
    "npm": "npm",
    "golang": "go-module",
    "maven": "java-archive",
    "cargo": "cargo",
    "gem": "gem",
    "nuget": "nuget",
    "composer": "composer",
    "hex": "hex",
    "pub": "pub",
    "conan": "conan",
    "swift": "swift",
    "cocoapods": "cocoapods",
    "oci": "oci",
    "docker": "oci",
    "generic": "binary",
}

_NON_LISTENING_STATES = frozenset(
    {
        "established",
        "syn_sent",
        "syn_recv",
        "fin_wait1",
        "fin_wait2",
        "time_wait",
        "close_wait",
        "last_ack",
        "closing",
        "closed",
    }
)

_VERIFIED_CONFIDENCE = frozenset({"high", "verified"})
_UNVERIFIED_CONFIDENCE = frozenset(
    {"low", "medium", "none", "unverified", "heuristic", "inferred", "guessed", "unknown"}
)

# Pagination and completeness metadata keys inspected on JSON envelopes.
_STRICT_NEXT_PAGE_KEYS = frozenset(
    {
        "@odata.nextlink",
        "odata.nextlink",
        "nextlink",
        "next_link",
        "next_page",
        "nextpage",
        "next_url",
        "nexturl",
        "next_href",
        "nexthref",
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
        "more_url",
        "moreurl",
    }
)

_WRAPPER_ONLY_NEXT_PAGE_KEYS = frozenset({"next", "after", "cursor"})

_TRUTHY_INCOMPLETE_KEYS = frozenset(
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
        "overflow",
        "limit_reached",
        "limitreached",
    }
)

_FALSY_INCOMPLETE_KEYS = frozenset(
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
        "expected_count",
        "expectedcount",
        "@odata.count",
        "odata.count",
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

_CURRENT_PAGE_KEYS = frozenset(
    {
        "page",
        "current_page",
        "currentpage",
        "page_number",
        "pagenumber",
    }
)

_OFFSET_KEYS = frozenset(
    {
        "offset",
        "start",
        "start_index",
        "startindex",
        "startat",
        "skip",
    }
)

_ENVELOPE_BAD_STATUSES = frozenset(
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

_METADATA_CONTAINERS = (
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

_WRAPPER_LIST_KEYS: Tuple[str, ...] = (
    "value",
    "resources",
    "items",
    "results",
    "result",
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


# ---------------------------------------------------------------------------
# Payload parsing
# ---------------------------------------------------------------------------

def _reject_nonfinite_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is not allowed ({token})")


def _parse_finite_float(token: str) -> float:
    if len(token) > MAX_FIELD_LENGTH:
        raise ValueError("Numeric token exceeds maximum field length")
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite or overflowing JSON float ({token})")
    return val


def _parse_bounded_int(token: str) -> int:
    digits = token.lstrip("+-")
    if len(digits) > MAX_INT_DIGITS:
        raise ValueError(f"JSON integer exceeds maximum digit limit ({MAX_INT_DIGITS})")
    return int(token)


def _no_duplicate_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON key {key!r}")
        if len(key) > MAX_FIELD_LENGTH:
            raise ValueError("JSON key exceeds maximum field length")
        out[key] = value
    return out


def _check_json_limits(obj: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: List[Tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds limit ({max_depth})")
        if isinstance(current, dict):
            for v in current.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
                elif isinstance(v, str) and len(v) > MAX_FIELD_LENGTH:
                    raise ValueError("JSON string value exceeds maximum field length")
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
                elif isinstance(item, str) and len(item) > MAX_FIELD_LENGTH:
                    raise ValueError("JSON string value exceeds maximum field length")
        elif isinstance(current, str) and len(current) > MAX_FIELD_LENGTH:
            raise ValueError("JSON string value exceeds maximum field length")


def _loads_strict(text: str) -> Any:
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_pairs,
            parse_constant=_reject_nonfinite_constant,
            parse_float=_parse_finite_float,
            parse_int=_parse_bounded_int,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting depth overflow") from exc
    except ValueError:
        raise
    _check_json_limits(parsed)
    return parsed


def _is_nonempty_cursor(val: Any) -> bool:
    if val is None or val is False:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, dict):
        return any(_is_nonempty_cursor(v) for v in val.values())
    if isinstance(val, (list, tuple)):
        return len(val) > 0
    return True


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
        if s and re.match(r"^-?\d+$", s):
            if len(s.lstrip("-")) > MAX_INT_DIGITS:
                raise ValueError("Integer metadata value overflow")
            return int(s)
    return None


def _validate_completeness(
    container: Mapping[str, Any],
    items_count: Optional[int],
    is_wrapper: bool,
) -> None:
    """Reject envelopes or documents that declare pagination or partial data."""
    # Collect the container itself plus known metadata sub-dicts (up to 3 levels).
    to_check: List[Mapping[str, Any]] = [container]
    seen_ids = {id(container)}
    queue: List[Tuple[Mapping[str, Any], int]] = [(container, 0)]
    while queue:
        cur, depth = queue.pop(0)
        if depth >= 3:
            continue
        for k, v in cur.items():
            if k in _METADATA_CONTAINERS and isinstance(v, Mapping) and id(v) not in seen_ids:
                seen_ids.add(id(v))
                to_check.append(v)
                queue.append((v, depth + 1))

    # Top-level errors array on API envelopes (CrowdStrike, Graph, etc.).
    if is_wrapper:
        errors = container.get("errors")
        if isinstance(errors, list) and len(errors) > 0:
            raise ValueError("API response contains non-empty errors list")
        err = container.get("error")
        if err not in (None, "", False, {}, []):
            raise ValueError("API response contains an error payload")

    for block in to_check:
        # Check wrapper export status only on envelopes or explicit batch/export status keys.
        for status_key in ("export_status", "batch_status", "job_status"):
            if status_key in block and isinstance(block[status_key], str):
                if block[status_key].strip().lower() in _ENVELOPE_BAD_STATUSES:
                    raise ValueError(f"Incomplete export status {block[status_key]!r}")
        if is_wrapper and block is container:
            st = block.get("status")
            if isinstance(st, str) and st.strip().lower() in _ENVELOPE_BAD_STATUSES:
                raise ValueError(f"Incomplete wrapper status {st!r}")

        total_seen: Optional[int] = None
        offset_seen: Optional[int] = None

        for raw_key, val in block.items():
            low = raw_key.lower()

            check_wrapper_next = is_wrapper or (block is not container)
            if (
                low in _STRICT_NEXT_PAGE_KEYS
                or (check_wrapper_next and low in _WRAPPER_ONLY_NEXT_PAGE_KEYS)
            ) and _is_nonempty_cursor(val):
                raise ValueError(f"Paginated export rejected because {raw_key!r} is populated")

            if low in _TRUTHY_INCOMPLETE_KEYS:
                bval = _as_bool_strict(val)
                if bval is True:
                    raise ValueError(f"Partial export rejected because {raw_key!r} is true")

            if low in _FALSY_INCOMPLETE_KEYS:
                bval = _as_bool_strict(val)
                if bval is False:
                    raise ValueError(f"Partial export rejected because {raw_key!r} is false")

            if is_wrapper and items_count is not None:
                if low in _TOTAL_COUNT_KEYS:
                    tval = _as_int_strict(val)
                    if tval is not None:
                        total_seen = tval
                        if tval > items_count:
                            raise ValueError(
                                f"Partial export rejected because {raw_key} ({tval}) exceeds returned items ({items_count})"
                            )
                        if tval < 0:
                            raise ValueError(f"Invalid negative count in {raw_key}")

                if low in _TOTAL_PAGES_KEYS:
                    pval = _as_int_strict(val)
                    if pval is not None and pval > 1:
                        raise ValueError(
                            f"Paginated export rejected because {raw_key} is {pval}"
                        )

                if low in _CURRENT_PAGE_KEYS:
                    cval = _as_int_strict(val)
                    if cval is not None and cval > 1:
                        raise ValueError(
                            f"Paginated export rejected because {raw_key} is {cval}"
                        )

                if low in _OFFSET_KEYS:
                    oval = _as_int_strict(val)
                    if oval is not None:
                        offset_seen = oval

        if is_wrapper and items_count is not None and offset_seen is not None:
            if offset_seen < 0:
                raise ValueError("Invalid negative pagination offset")
            # Some APIs (CrowdStrike) return next offset == total when the single page holds all items.
            if offset_seen > 0 and not (total_seen is not None and total_seen == items_count and offset_seen == total_seen):
                raise ValueError(
                    f"Partial export rejected because pagination offset is {offset_seen}"
                )

    # CycloneDX metadata.properties completeness check (swinv:scan:incomplete).
    meta = container.get("metadata")
    if isinstance(meta, Mapping):
        props = meta.get("properties")
        if isinstance(props, list):
            for prop in props:
                if isinstance(prop, Mapping):
                    pname = str(prop.get("name") or "").strip().lower()
                    pval = str(prop.get("value") or "").strip().lower()
                    if pname in ("swinv:scan:incomplete", "incomplete") and pval == "true":
                        raise ValueError("Incomplete SBOM scan rejected")


def _is_cyclonedx_doc(doc: Mapping[str, Any]) -> bool:
    if str(doc.get("bomFormat") or "").strip().lower() == "cyclonedx":
        return True
    if "specVersion" in doc and "components" in doc and isinstance(doc.get("components"), list):
        return True
    return False


def _is_spdx_doc(doc: Mapping[str, Any]) -> bool:
    if "spdxVersion" in doc:
        return True
    if "SPDXID" in doc and "packages" in doc and isinstance(doc.get("packages"), list):
        return True
    return False


def _is_swinv_report_doc(doc: Mapping[str, Any]) -> bool:
    return (
        isinstance(doc.get("host"), Mapping)
        and isinstance(doc.get("components"), list)
        and ("scan" in doc or "tool" in doc)
    )


def _unwrap_json_object(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    # Single structured documents keep their envelope so adapt() retains metadata.
    if _is_cyclonedx_doc(doc) or _is_spdx_doc(doc) or _is_swinv_report_doc(doc):
        _validate_completeness(doc, items_count=None, is_wrapper=False)
        return [doc]

    # Check Qualys nested JSON export wrapper.
    if "HOST_LIST_VM_DETECTION_OUTPUT" in doc and isinstance(doc["HOST_LIST_VM_DETECTION_OUTPUT"], dict):
        resp = doc["HOST_LIST_VM_DETECTION_OUTPUT"].get("RESPONSE")
        if isinstance(resp, dict):
            _validate_completeness(doc, items_count=None, is_wrapper=True)
            _validate_completeness(resp, items_count=None, is_wrapper=True)
            if "WARNING" in resp and resp["WARNING"]:
                warn = resp["WARNING"]
                if isinstance(warn, dict) and warn.get("URL"):
                    raise ValueError("Paginated Qualys export rejected because WARNING.URL is present")
                if isinstance(warn, str) and "truncat" in warn.lower():
                    raise ValueError("Truncated Qualys export rejected")
            host_list = resp.get("HOST_LIST")
            if isinstance(host_list, dict) and "HOST" in host_list:
                hosts = host_list["HOST"]
                if isinstance(hosts, dict):
                    hosts = [hosts]
                if isinstance(hosts, list):
                    return _validate_record_list(hosts)

    # Check nested standard wrappers (d.results, response.data, data.items, result.records).
    nested_candidates: Tuple[Tuple[str, str], ...] = (
        ("d", "results"),
        ("response", "data"),
        ("response", "results"),
        ("response", "items"),
        ("response", "records"),
        ("data", "items"),
        ("data", "records"),
        ("data", "results"),
        ("data", "rows"),
        ("result", "records"),
        ("result", "items"),
    )
    for outer, inner in nested_candidates:
        outer_val = doc.get(outer)
        if isinstance(outer_val, dict) and isinstance(outer_val.get(inner), list):
            items = _validate_record_list(outer_val[inner])
            _validate_completeness(doc, items_count=len(items), is_wrapper=True)
            _validate_completeness(outer_val, items_count=len(items), is_wrapper=True)
            return items

    # Check top-level vendor wrapper list keys.
    for key in _WRAPPER_LIST_KEYS:
        val = doc.get(key)
        if isinstance(val, list):
            # Distinguish a single entity record (which happens to contain a field list
            # such as software/vulnerabilities alongside a device_id) from a batch envelope.
            if key in ("software", "packages", "vulnerabilities", "findings", "detections", "applications") and any(
                id_k in doc for id_k in ("device_id", "DeviceId", "deviceId", "machine_id", "aid", "host_id", "HOST_ID", "asset_id", "sys_id")
            ):
                continue
            items = _validate_record_list(val)
            _validate_completeness(doc, items_count=len(items), is_wrapper=True)
            return items

    # Single standalone record object.
    _validate_completeness(doc, items_count=1, is_wrapper=False)
    return [doc]


def _validate_record_list(items: List[Any]) -> List[Dict[str, Any]]:
    if len(items) > MAX_ROWS:
        raise ValueError(f"Record count exceeds limit ({MAX_ROWS})")
    out: List[Dict[str, Any]] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"Expected JSON object at index {idx}, got {type(item).__name__}")
        out.append(item)
    return out


def _parse_json_payload(text: str) -> List[Dict[str, Any]]:
    parsed = _loads_strict(text)
    if isinstance(parsed, list):
        rows = _validate_record_list(parsed)
        for idx, row in enumerate(rows):
            try:
                _validate_completeness(row, items_count=None, is_wrapper=False)
            except ValueError as exc:
                raise ValueError(f"Row {idx} rejected ({exc})") from exc
        return rows
    if isinstance(parsed, dict):
        return _unwrap_json_object(parsed)
    raise ValueError(f"Top-level JSON value must be an object or array, got {type(parsed).__name__}")


def _parse_ndjson_payload(text: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        if len(rows) >= MAX_ROWS:
            raise ValueError(f"NDJSON record count exceeds limit ({MAX_ROWS})")
        try:
            obj = _loads_strict(line)
        except ValueError as exc:
            raise ValueError(f"Malformed or truncated NDJSON on line {line_no} ({exc})") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"NDJSON line {line_no} must be a JSON object")
        try:
            _validate_completeness(obj, items_count=None, is_wrapper=False)
        except ValueError as exc:
            raise ValueError(f"NDJSON line {line_no} rejected ({exc})") from exc
        rows.append(obj)
    if not rows:
        raise ValueError("NDJSON payload contains no records")
    return rows


def _check_csv_quotes_closed(text: str) -> None:
    """Detect unterminated quoted fields in RFC 4180 CSV."""
    in_quotes = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            if in_quotes:
                if i + 1 < n and text[i + 1] == '"':
                    i += 2
                    continue
                in_quotes = False
            else:
                in_quotes = True
        i += 1
    if in_quotes:
        raise ValueError("Truncated CSV payload with unterminated quote")


def _count_unquoted_delimiters(line: str) -> Dict[str, int]:
    counts = {",": 0, ";": 0, "\t": 0, "|": 0}
    in_quotes = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == '"':
            if in_quotes and i + 1 < n and line[i + 1] == '"':
                i += 2
                continue
            in_quotes = not in_quotes
        elif not in_quotes and ch in counts:
            counts[ch] += 1
        i += 1
    return counts


def _parse_csv_payload(text: str) -> List[Dict[str, Any]]:
    _check_csv_quotes_closed(text)

    first_nonempty = ""
    for line in text.splitlines():
        if line.strip():
            first_nonempty = line
            break
    if not first_nonempty:
        raise ValueError("CSV payload is empty")

    delim_counts = _count_unquoted_delimiters(first_nonempty)
    other_delims = [d for d in (";", "\t", "|") if delim_counts[d] > 0]
    if delim_counts[","] == 0:
        if other_delims:
            raise ValueError("Ambiguous or non-comma CSV delimiter detected in header")
        raise ValueError("Ambiguous CSV header with fewer than two comma-separated columns")
    if other_delims:
        raise ValueError("Ambiguous CSV header contains multiple competing delimiters")

    try:
        reader = csv.reader(io.StringIO(text, newline=""), delimiter=",", quotechar='"', strict=True)
        raw_rows = []
        for idx, row in enumerate(reader):
            if idx == 0:
                header = row
                if len(header) > MAX_COLUMNS:
                    raise ValueError(f"CSV header exceeds column limit ({MAX_COLUMNS})")
                seen_headers: Dict[str, str] = {}
                clean_header: List[str] = []
                for col_idx, col in enumerate(header):
                    if len(col) > MAX_FIELD_LENGTH:
                        raise ValueError("CSV header cell exceeds maximum field length")
                    stripped = col.strip()
                    if not stripped:
                        raise ValueError(f"Blank CSV column header at position {col_idx}")
                    norm = stripped.lower()
                    if norm in seen_headers:
                        raise ValueError(f"Duplicate CSV column header {stripped!r}")
                    seen_headers[norm] = stripped
                    clean_header.append(stripped)
                continue
            if not row:
                continue
            if len(raw_rows) >= MAX_ROWS:
                raise ValueError(f"CSV row count exceeds limit ({MAX_ROWS})")
            if len(row) != len(clean_header):
                raise ValueError(
                    f"Malformed or truncated CSV row {idx + 1} has {len(row)} columns, expected {len(clean_header)}"
                )
            record: Dict[str, Any] = {}
            for col_name, cell in zip(clean_header, row):
                if len(cell) > MAX_FIELD_LENGTH:
                    raise ValueError(f"CSV cell exceeds maximum field length on row {idx + 1}")
                record[col_name] = cell
            raw_rows.append(record)
    except csv.Error as exc:
        raise ValueError(f"Malformed CSV payload ({exc})") from exc

    return raw_rows


def _looks_like_xml(stripped: str) -> bool:
    if not stripped.startswith("<"):
        return False
    low = stripped[:64].lower()
    if low.startswith(("<?xml", "<!doctype", "<html", "<!--")):
        return True
    return bool(re.match(r"^<[A-Za-z_][A-Za-z0-9_:\-]*[\s>/]", stripped))


def parse_payload(text: str, format: str = "auto") -> List[Dict[str, Any]]:
    """Parse a CSV, JSON, or NDJSON payload into a list of raw record dicts.

    Rejects empty input, XML/HTML documents, duplicate JSON keys, duplicate CSV
    headers, non-finite JSON numbers, overflow beyond module bounds, truncated
    or ragged batches, ambiguous CSV delimiters, and partial/paginated exports.
    """
    if not isinstance(text, str):
        raise ValueError("Payload must be a string")
    if not isinstance(format, str):
        raise ValueError("Format must be a string")

    fmt = format.strip().lower()
    if fmt not in ("auto", "csv", "json", "ndjson"):
        raise ValueError(f"Unsupported format {format!r}")

    if "\x00" in text:
        raise ValueError("Payload contains NUL bytes")

    encoded_size = len(text.encode("utf-8"))
    if encoded_size > MAX_PAYLOAD_BYTES:
        raise ValueError(f"Payload size ({encoded_size} bytes) exceeds limit ({MAX_PAYLOAD_BYTES})")

    if text.startswith("\ufeff"):
        text = text[1:]

    stripped = text.strip()
    if not stripped:
        raise ValueError("Payload is empty")

    if _looks_like_xml(stripped):
        raise ValueError("XML and HTML payloads are not supported")

    if fmt == "json":
        return _parse_json_payload(stripped)
    if fmt == "ndjson":
        return _parse_ndjson_payload(stripped)
    if fmt == "csv":
        return _parse_csv_payload(text)

    # Auto-detection.
    if stripped[0] in ("{", "["):
        try:
            return _parse_json_payload(stripped)
        except ValueError as json_exc:
            # Distinguish NDJSON streams from broken/truncated JSON documents.
            if stripped[0] == "{" and "\n" in stripped:
                lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
                if len(lines) > 1 and lines[0].startswith("{") and lines[0].endswith("}"):
                    return _parse_ndjson_payload(stripped)
            raise json_exc

    return _parse_csv_payload(text)


# ---------------------------------------------------------------------------
# Mapping, path lookup, and normalization helpers
# ---------------------------------------------------------------------------

def _validate_mapping(mapping: Optional[Mapping[str, Any]]) -> Dict[str, str]:
    if mapping is None:
        return {}
    if not isinstance(mapping, Mapping):
        raise ValueError("Mapping must be a dict")
    clean: Dict[str, str] = {}
    for k, v in mapping.items():
        if not isinstance(k, str) or not k.strip():
            raise ValueError("Mapping keys must be non-empty strings")
        if not isinstance(v, str):
            raise ValueError(f"Mapping value for {k!r} must be a string")
        if not v.startswith("=") and not v.strip():
            raise ValueError(f"Mapping source path for {k!r} must not be empty")
        clean[k.strip()] = v if v.startswith("=") else v.strip()
    return clean


def _extract_path(row: Mapping[str, Any], spec: str) -> Any:
    """Resolve a literal ('=value'), direct key, or nested dot path."""
    if spec.startswith("="):
        return spec[1:]
    if spec in row:
        return row[spec]
    parts = spec.split(".")
    cur: Any = row
    idx = 0
    while idx < len(parts):
        if isinstance(cur, Mapping):
            # Support dotted keys nested inside an object (e.g. All_Traffic.src).
            remaining = ".".join(parts[idx:])
            if remaining in cur:
                return cur[remaining]
            part = parts[idx]
            if part in cur:
                cur = cur[part]
                idx += 1
                continue
            return None
        if isinstance(cur, list):
            part = parts[idx]
            if part.isdigit():
                pos = int(part)
                if 0 <= pos < len(cur):
                    cur = cur[pos]
                    idx += 1
                    continue
            return None
        return None
    return cur


def _first_present(row: Mapping[str, Any], *paths: str) -> Any:
    for path in paths:
        val = _extract_path(row, path)
        if val is None:
            continue
        if isinstance(val, str) and not val.strip():
            continue
        if isinstance(val, (list, dict)) and len(val) == 0:
            continue
        return val
    return None


def _mapped_or(row: Mapping[str, Any], mapping: Dict[str, str], canonical: str, *fallbacks: str) -> Any:
    if canonical in mapping:
        val = _extract_path(row, mapping[canonical])
        if val is not None and not (isinstance(val, str) and not val.strip()):
            return val
        return None
    return _first_present(row, *fallbacks)


def _clean_str(val: Any) -> Optional[str]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (dict, list)):
        return None
    s = str(val).strip()
    return s if s else None


def _clean_durable_id(val: Any) -> Optional[str]:
    s = _clean_str(val)
    if s is None:
        return None
    if s.lower() in _PLACEHOLDER_IDS:
        return None
    return s


def _clean_hostname(val: Any) -> Optional[str]:
    s = _clean_str(val)
    if s is None:
        return None
    if s.lower() in _PLACEHOLDER_IDS:
        return None
    return s


def _is_ip_literal(val: str) -> bool:
    try:
        ipaddress.ip_address(val.strip())
        return True
    except ValueError:
        return False


def _normalize_operation(val: Any) -> str:
    if val is None or (isinstance(val, str) and not val.strip()):
        return "upsert"
    s = str(val).strip().lower()
    if s in ("upsert", "add", "added", "insert", "update", "updated", "changed", "snapshot", "present"):
        return "upsert"
    if s in ("remove", "removed", "delete", "deleted", "absent"):
        return "remove"
    raise ValueError(f"Unsupported operation {val!r}")


def _normalize_observed_at(val: Any) -> Optional[Union[int, float, str]]:
    if val is None:
        return None
    if isinstance(val, bool):
        raise ValueError("observed_at must be epoch seconds or ISO8601, not bool")
    if isinstance(val, (int, float)):
        if not math.isfinite(val):
            raise ValueError("observed_at must be finite")
        if val < _MIN_EPOCH_SECONDS or val > _MAX_EPOCH_SECONDS:
            raise ValueError(f"observed_at epoch seconds out of valid range ({val})")
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        # Numeric epoch string.
        if re.match(r"^-?\d+(?:\.\d+)?$", s):
            if len(s.split(".")[0].lstrip("-")) > MAX_INT_DIGITS:
                raise ValueError("observed_at numeric overflow")
            num: Union[int, float] = float(s) if "." in s else int(s)
            if not math.isfinite(num) or num < _MIN_EPOCH_SECONDS or num > _MAX_EPOCH_SECONDS:
                raise ValueError(f"observed_at epoch seconds out of valid range ({s})")
            return num
        m = _ISO8601_RE.match(s)
        if not m:
            raise ValueError(f"Invalid observed_at timestamp {val!r}")
        year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
        hour = int(m.group(4)) if m.group(4) is not None else 0
        minute = int(m.group(5)) if m.group(5) is not None else 0
        second = int(m.group(6)) if m.group(6) is not None else 0
        if m.group(10) is not None and m.group(11) is not None:
            tz_h, tz_m = int(m.group(10)), int(m.group(11))
            if tz_h > 23 or tz_m > 59:
                raise ValueError(f"Invalid timezone offset in observed_at {val!r}")
        try:
            _dt.datetime(year, month, day, hour, minute, second)
        except ValueError as exc:
            raise ValueError(f"Invalid calendar date in observed_at {val!r}") from exc
        # Normalize space separator to T and cap fractional seconds to 6 digits for Python 3.9 fromisoformat.
        if " " in s:
            s = s.replace(" ", "T", 1)
        frac = m.group(7)
        if frac and len(frac) > 6:
            s = s.replace(f".{frac}", f".{frac[:6]}", 1)
        return s
    raise ValueError(f"Unsupported observed_at type {type(val).__name__}")


def _normalize_utc_observed_at(val: Any) -> Optional[Union[int, float, str]]:
    """Normalize observed_at for vendor fields documented as UTC without offset."""
    ts = _normalize_observed_at(val)
    if isinstance(ts, str) and "T" in ts and not re.search(r"(?:[Zz]|[+-]\d{2}:?\d{2})$", ts):
        return ts + "Z"
    return ts


def _parse_cpe_identity(cpe: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Extract (vendor, product, version) from a structured CPE 2.2 or 2.3 string."""
    s = (cpe or "").strip()
    if s.startswith("cpe:2.3:"):
        parts = s.split(":")
        if len(parts) >= 6:
            vendor = parts[3] if parts[3] not in ("", "*", "-") else None
            product = parts[4] if parts[4] not in ("", "*", "-") else None
            version = parts[5] if parts[5] not in ("", "*", "-") else None
            return vendor, product, version
    elif s.startswith("cpe:/"):
        parts = s[5:].split(":")
        if len(parts) >= 3:
            vendor = parts[1] if parts[1] not in ("", "*", "-") else None
            product = parts[2] if parts[2] not in ("", "*", "-") else None
            version = parts[3] if len(parts) >= 4 and parts[3] not in ("", "*", "-") else None
            return vendor, product, version
    return None, None, None


def _normalize_port(val: Any, allow_zero: bool = False) -> Optional[int]:
    if val is None or (isinstance(val, str) and not val.strip()):
        return None
    if isinstance(val, bool):
        raise ValueError("Port must be an integer, not bool")
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError(f"Invalid port {val!r}")
        port = int(val)
    elif isinstance(val, int):
        port = val
    elif isinstance(val, str):
        s = val.strip()
        if not re.match(r"^-?\d+$", s):
            raise ValueError(f"Invalid port {val!r}")
        if len(s.lstrip("-")) > 10:
            raise ValueError(f"Port overflow {val!r}")
        port = int(s)
    else:
        raise ValueError(f"Invalid port {val!r}")
    low = 0 if allow_zero else 1
    if port < low or port > 65535:
        raise ValueError(f"Port {port} out of range ({low}..65535)")
    return port


def _normalize_nonneg_int(val: Any, field_name: str) -> Optional[int]:
    if val is None or (isinstance(val, str) and not val.strip()):
        return None
    if isinstance(val, bool):
        raise ValueError(f"{field_name} must be an integer, not bool")
    if isinstance(val, int):
        num = val
    elif isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError(f"Invalid integer for {field_name} ({val!r})")
        num = int(val)
    elif isinstance(val, str):
        s = val.strip()
        if not re.match(r"^-?\d+$", s):
            raise ValueError(f"Invalid integer for {field_name} ({val!r})")
        if len(s.lstrip("-")) > MAX_INT_DIGITS:
            raise ValueError(f"Integer overflow for {field_name}")
        num = int(s)
    else:
        raise ValueError(f"Invalid integer for {field_name}")
    if num < 0:
        raise ValueError(f"{field_name} must not be negative ({num})")
    return num


def _normalize_protocol(val: Any) -> Optional[str]:
    s = _clean_str(val)
    if s is None:
        return None
    low = s.lower()
    if low in _IANA_PROTOCOLS:
        return _IANA_PROTOCOLS[low]
    return low


def _normalize_ip(val: Any) -> Tuple[str, str, Optional[int]]:
    s = _clean_str(val)
    if s is None:
        raise ValueError("IP address is missing")
    # Handle IPv6 zone index (e.g. fe80::1%eth0) or brackets.
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    if "%" in s:
        s = s.split("%", 1)[0]
    prefix_len: Optional[int] = None
    if "/" in s:
        try:
            iface = ipaddress.ip_interface(s)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address {val!r}") from exc
        addr = iface.ip
        prefix_len = iface.network.prefixlen
    else:
        try:
            addr = ipaddress.ip_address(s)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address {val!r}") from exc
    family = "ipv4" if addr.version == 4 else "ipv6"
    return str(addr), family, prefix_len


def _derive_bind_scope(address: Optional[str]) -> Optional[str]:
    if not address:
        return None
    if address in ("0.0.0.0", "::", "*"):
        return "wildcard"
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if ip.is_unspecified:
        return "wildcard"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    return "specific"


def _normalize_arch(val: Any) -> Optional[str]:
    s = _clean_str(val)
    if s is None:
        return None
    return _ARCH_MAP.get(s.lower(), s.lower())


def _normalize_os_id(val: Any) -> Tuple[Optional[str], Optional[str]]:
    """Extract conservative os_id and optional os_version_id from platform strings."""
    s = _clean_str(val)
    if s is None:
        return None, None
    low = s.lower()
    # Exact Defender / Intune / CrowdStrike platform tokens.
    m = re.match(r"^windows\s*server\s*(\d{4}(?:\s*r2)?)$", low)
    if m:
        return "windows", f"server-{m.group(1).replace(' ', '')}"
    m = re.match(r"^windows\s*(\d+(?:\.\d+)?)$", low)
    if m:
        return "windows", m.group(1)
    if low in ("windows", "win", "microsoft windows"):
        return "windows", None
    if low in ("macos", "mac os", "mac os x", "os x", "darwin"):
        return "macos", None
    if low in ("ubuntu", "debian", "rhel", "centos", "alpine", "sles", "opensuse", "fedora", "rocky", "almalinux", "amazon", "oracle", "arch", "linux", "ios", "ipados", "android"):
        return low, None
    if "ubuntu" in low:
        return "ubuntu", None
    if "debian" in low:
        return "debian", None
    if "red hat" in low or "rhel" in low:
        return "rhel", None
    if "alpine" in low:
        return "alpine", None
    if "windows" in low:
        return "windows", None
    if "mac" in low or "darwin" in low:
        return "macos", None
    if "linux" in low:
        return "linux", None
    return low, None


def _normalize_str_list(val: Any, split_semicolon: bool = False) -> List[str]:
    if val is None:
        return []
    if isinstance(val, list):
        out: List[str] = []
        for item in val:
            s = _clean_str(item)
            if s and s not in out:
                out.append(s)
        return out
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return []
        if s.startswith("[") and s.endswith("]"):
            try:
                parsed = _loads_strict(s)
                if isinstance(parsed, list):
                    return _normalize_str_list(parsed)
            except ValueError:
                pass
        if split_semicolon and ";" in s:
            return [part.strip() for part in s.split(";") if part.strip()]
        return [s]
    s = _clean_str(val)
    return [s] if s else []


def _normalize_cpes(val: Any) -> List[str]:
    raw = _normalize_str_list(val, split_semicolon=True)
    out: List[str] = []
    for item in raw:
        # Handle space-separated CPE strings occasionally emitted by scanners.
        if item.count("cpe:") > 1 and " " in item:
            for part in item.split():
                if part.startswith("cpe:") and part not in out:
                    out.append(part)
        elif item not in out:
            out.append(item)
    return out


def _normalize_paths(val: Any) -> Tuple[Optional[str], List[str]]:
    paths = _normalize_str_list(val, split_semicolon=True)
    if not paths:
        return None, []
    return paths[0], paths


def _ecosystem_from_purl(purl_str: Optional[str]) -> Optional[str]:
    if not purl_str:
        return None
    parsed = purllib.parse(purl_str)
    ptype = parsed.get("type", "").lower()
    if not ptype:
        return None
    return _PURL_TYPE_TO_ECOSYSTEM.get(ptype, ptype)


def _listener_purl_if_verified(
    raw_purl: Any,
    verified_flag: Any = None,
    confidence: Any = None,
) -> Optional[str]:
    purl_str = _clean_str(raw_purl)
    if not purl_str or not purl_str.startswith("pkg:"):
        return None
    if verified_flag is not None:
        b = _as_bool_strict(verified_flag)
        if b is True:
            return purl_str
        return None
    conf = (_clean_str(confidence) or "").lower()
    if conf in _VERIFIED_CONFIDENCE:
        return purl_str
    return None


def _extract_cves(val: Any) -> List[str]:
    items = _normalize_str_list(val, split_semicolon=True)
    out: List[str] = []
    for item in items:
        matches = _CVE_RE.findall(item)
        if matches:
            for cve in matches:
                up = cve.upper()
                if up not in out:
                    out.append(up)
        elif "," in item:
            for part in item.split(","):
                p = part.strip()
                if p and p not in out:
                    out.append(p)
        elif item not in out:
            out.append(item)
    return out


def _sn_ref(val: Any) -> Tuple[Optional[str], Optional[str]]:
    """Extract (value, display_value) from a ServiceNow field or reference object."""
    if isinstance(val, Mapping):
        return _clean_str(val.get("value")), _clean_str(val.get("display_value"))
    s = _clean_str(val)
    return s, None


def _base_record(
    kind: str,
    device_id: Optional[str],
    hostname: Optional[str] = None,
    observed_at: Optional[Union[int, float, str]] = None,
    record_id: Optional[str] = None,
    operation: str = "upsert",
    machine_id: Optional[str] = None,
    os_id: Optional[str] = None,
    os_version_id: Optional[str] = None,
    architecture: Optional[str] = None,
) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "kind": kind,
        "operation": operation,
    }
    if device_id is not None:
        rec["device_id"] = device_id
    if hostname is not None:
        rec["hostname"] = hostname
    if observed_at is not None:
        rec["observed_at"] = observed_at
    if record_id is not None:
        rec["record_id"] = record_id
    if machine_id is not None:
        rec["machine_id"] = machine_id
    if os_id is not None:
        rec["os_id"] = os_id
    if os_version_id is not None:
        rec["os_version_id"] = os_version_id
    if architecture is not None:
        rec["architecture"] = architecture
    return rec


def _prune_empty(rec: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in rec.items():
        if v is None:
            continue
        if isinstance(v, str) and not v.strip():
            continue
        if isinstance(v, (list, dict)) and len(v) == 0:
            continue
        out[k] = v
    return out


def _validate_canonical(rec: Dict[str, Any]) -> Dict[str, Any]:
    clean = _prune_empty(rec)
    kind = clean.get("kind")
    if kind not in CANONICAL_KINDS:
        raise ValueError(f"Invalid canonical kind {kind!r}")

    op = clean.get("operation", "upsert")
    clean["operation"] = _normalize_operation(op)

    if "observed_at" in clean:
        norm_ts = _normalize_observed_at(clean["observed_at"])
        if norm_ts is None:
            clean.pop("observed_at", None)
        else:
            clean["observed_at"] = norm_ts

    if kind != "flow":
        did = _clean_durable_id(clean.get("device_id"))
        if not did:
            raise ValueError(f"Record of kind {kind!r} requires a durable device_id")
        clean["device_id"] = did
    elif "device_id" in clean:
        did = _clean_durable_id(clean.get("device_id"))
        if did:
            clean["device_id"] = did
        else:
            clean.pop("device_id", None)

    # A removal names the previously imported record. Product details
    # are often unavailable once the installation is gone.
    if clean["operation"] == "remove" and clean.get("record_id"):
        return clean

    if kind == "software":
        if "cpes" in clean:
            cpes = _normalize_cpes(clean["cpes"])
            if cpes:
                clean["cpes"] = cpes
            else:
                clean.pop("cpes", None)
        if not clean.get("type"):
            inferred_eco = _ecosystem_from_purl(clean.get("purl"))
            clean["type"] = inferred_eco or "binary"
        has_evidence = any(
            clean.get(f) for f in ("name", "purl", "cpes", "path", "installation_id", "vendor")
        )
        if not has_evidence:
            raise ValueError("Software record requires at least one product identity field")

    elif kind == "listener":
        port = _normalize_port(clean.get("port"), allow_zero=False)
        if port is None:
            raise ValueError("Listener record requires a valid port")
        clean["port"] = port
        if "protocol" in clean:
            proto = _normalize_protocol(clean["protocol"])
            if proto:
                clean["protocol"] = proto
            else:
                clean.pop("protocol", None)
        if "address" in clean:
            addr_raw = str(clean["address"]).strip()
            if addr_raw == "*":
                clean["address"] = "0.0.0.0"
                clean.setdefault("bind_scope", "wildcard")
            else:
                ip_str, family, _ = _normalize_ip(addr_raw)
                clean["address"] = ip_str
                clean.setdefault("family", family)
        if "bind_scope" not in clean and "address" in clean:
            scope = _derive_bind_scope(clean["address"])
            if scope:
                clean["bind_scope"] = scope

    elif kind == "address":
        ip_str, family, prefix_len = _normalize_ip(clean.get("address"))
        clean["address"] = ip_str
        clean.setdefault("family", family)
        if prefix_len is not None:
            clean.setdefault("prefix_length", prefix_len)

    elif kind == "flow":
        src_ip, _, _ = _normalize_ip(clean.get("src_ip"))
        dest_ip, _, _ = _normalize_ip(clean.get("dest_ip"))
        clean["src_ip"] = src_ip
        clean["dest_ip"] = dest_ip
        port = _normalize_port(clean.get("port"), allow_zero=True)
        if port is None:
            raise ValueError("Flow record requires a valid port")
        clean["port"] = port
        proto = _normalize_protocol(clean.get("protocol"))
        if not proto:
            raise ValueError("Flow record requires a protocol")
        clean["protocol"] = proto
        if "sessions" in clean:
            sess = _normalize_nonneg_int(clean["sessions"], "sessions")
            if sess is not None:
                clean["sessions"] = sess
            else:
                clean.pop("sessions", None)
        if "action" in clean:
            clean["action"] = str(clean["action"]).strip().lower()

    elif kind == "external_finding":
        if not any(clean.get(f) for f in ("advisory_id", "finding_id", "name")):
            raise ValueError("External finding requires advisory_id, finding_id, or name")
        if "port" in clean:
            port = _normalize_port(clean["port"], allow_zero=False)
            if port is not None:
                clean["port"] = port
            else:
                clean.pop("port", None)
        if "protocol" in clean:
            proto = _normalize_protocol(clean["protocol"])
            if proto:
                clean["protocol"] = proto
            else:
                clean.pop("protocol", None)
        if "cpes" in clean:
            cpes = _normalize_cpes(clean["cpes"])
            if cpes:
                clean["cpes"] = cpes
            else:
                clean.pop("cpes", None)

    elif kind == "container":
        if not any(clean.get(f) for f in ("container_id", "container_name", "image_ref")):
            raise ValueError("Container record requires container_id, container_name, or image_ref")

    elif kind == "library":
        if not any(clean.get(f) for f in ("soname", "name", "path", "purl")):
            raise ValueError("Library record requires soname, name, path, or purl")

    elif kind == "patch":
        if not any(clean.get(f) for f in ("patch_id", "name")):
            raise ValueError("Patch record requires patch_id or name")

    elif kind == "config":
        if not any(clean.get(f) for f in ("name", "path", "config_kind")):
            raise ValueError("Config record requires name, path, or config_kind")

    return clean


def _apply_mapping_overrides(
    rec: Dict[str, Any],
    row: Mapping[str, Any],
    mapping: Dict[str, str],
    skip_fields: Sequence[str] = (),
) -> Dict[str, Any]:
    """Apply explicit user mapping overrides onto a canonical record."""
    if not mapping:
        return rec
    skip = set(skip_fields)
    out = dict(rec)
    for canonical_field, source_spec in mapping.items():
        if canonical_field in skip:
            continue
        val = _extract_path(row, source_spec)
        if val is None or (isinstance(val, str) and not val.strip()):
            continue
        if canonical_field == "cpes":
            out["cpes"] = _normalize_cpes(val)
        elif canonical_field == "device_id":
            did = _clean_durable_id(val)
            if did:
                out["device_id"] = did
        elif canonical_field == "operation":
            out["operation"] = _normalize_operation(val)
        elif canonical_field == "observed_at":
            out["observed_at"] = _normalize_observed_at(val)
        elif canonical_field == "port":
            out["port"] = _normalize_port(val, allow_zero=(out.get("kind") == "flow"))
        elif canonical_field == "protocol":
            out["protocol"] = _normalize_protocol(val)
        elif canonical_field == "sessions":
            out["sessions"] = _normalize_nonneg_int(val, "sessions")
        elif canonical_field == "architecture":
            out["architecture"] = _normalize_arch(val)
        elif canonical_field == "purl" and out.get("kind") == "listener":
            verified = _mapped_or(row, mapping, "ownership_verified", "ownership_verified", "verified")
            conf = _mapped_or(row, mapping, "confidence", "confidence")
            vpurl = _listener_purl_if_verified(val, verified_flag=verified, confidence=conf)
            if vpurl:
                out["purl"] = vpurl
            else:
                out.pop("purl", None)
        else:
            out[canonical_field] = val.strip() if isinstance(val, str) else val
    return out


# ---------------------------------------------------------------------------
# Profile adapters
# ---------------------------------------------------------------------------

def _adapt_generic(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    kind_raw = _mapped_or(row, mapping, "kind", "kind")
    kind = _clean_str(kind_raw)
    if not kind or kind.lower() not in CANONICAL_KINDS:
        raise ValueError(f"Generic adapter requires a valid canonical kind, got {kind_raw!r}")
    kind = kind.lower()

    rec: Dict[str, Any] = {
        "kind": kind,
        "operation": _normalize_operation(_mapped_or(row, mapping, "operation", "operation")),
    }

    common_fields = (
        "device_id",
        "hostname",
        "observed_at",
        "record_id",
        "machine_id",
        "os_id",
        "os_version_id",
        "architecture",
    )
    for field in common_fields:
        val = _mapped_or(row, mapping, field, field)
        if val is not None:
            if field == "architecture":
                rec[field] = _normalize_arch(val)
            elif field == "device_id":
                rec[field] = _clean_durable_id(val)
            elif field == "hostname":
                rec[field] = _clean_hostname(val)
            elif field == "observed_at":
                rec[field] = _normalize_observed_at(val)
            else:
                rec[field] = _clean_str(val)

    # Copy remaining mapped fields and canonical kind-specific fields.
    kind_fields: Dict[str, Tuple[str, ...]] = {
        "asset": ("fqdn", "os_pretty_name", "os_build", "os_edition", "kernel_release", "product_serial", "product_uuid", "system_vendor", "product_name", "virtualization", "boot_id"),
        "software": ("name", "version", "type", "purl", "cpes", "path", "locations", "vendor", "root", "installation_id", "source_package", "namespace", "language", "licenses", "found_by", "sha256", "owned_by", "missing_cpe"),
        "listener": ("protocol", "port", "address", "bind_scope", "executable", "purl", "family", "unit", "user", "pid", "processes", "confidence", "os_component", "root", "container_id", "container_name"),
        "address": ("address", "family", "interface", "mac", "prefix_length", "scope", "interface_type", "state"),
        "container": ("container_id", "container_name", "runtime", "state", "image_ref", "image_digest", "image_purl", "declared_endpoints", "endpoints"),
        "library": ("executable", "soname", "name", "version", "path", "purl", "os_component", "n_symbols", "listening", "root", "pid"),
        "patch": ("patch_id", "name", "status", "installed_at", "vendor", "description", "severity", "cves", "superseded_by"),
        "config": ("config_kind", "name", "path", "command", "executable", "attack", "n_evidence", "root", "value"),
        "flow": ("src_ip", "dest_ip", "port", "protocol", "action", "sessions", "src_port", "bytes_in", "bytes_out", "dvc"),
        "external_finding": ("advisory_id", "finding_id", "name", "status", "scanner", "severity", "cvss", "port", "protocol", "product_name", "product_version", "vendor", "path", "cpes", "first_seen", "last_seen", "output"),
        "heartbeat": ("digest", "n_components", "os_build", "os_display_version", "os_edition", "os_installation_type", "schema_version", "scan_id", "swinv_version", "counts", "sources", "scan_profile", "duration_ms", "inventory_components"),
    }

    for field in kind_fields.get(kind, ()):
        val = _mapped_or(row, mapping, field, field)
        if val is None:
            continue
        if field == "purl" and kind == "listener":
            verified = _mapped_or(row, mapping, "ownership_verified", "ownership_verified", "verified")
            conf = _mapped_or(row, mapping, "confidence", "confidence")
            vpurl = _listener_purl_if_verified(val, verified_flag=verified, confidence=conf)
            if vpurl:
                rec["purl"] = vpurl
        elif field == "cpes":
            rec["cpes"] = _normalize_cpes(val)
        elif field == "locations":
            primary, locs = _normalize_paths(val)
            if locs:
                rec["locations"] = locs
                rec.setdefault("path", primary)
        else:
            rec[field] = val.strip() if isinstance(val, str) else val

    # Include any extra custom canonical keys explicitly named in mapping.
    for canonical_field, source_spec in mapping.items():
        if canonical_field in rec or canonical_field in ("ownership_verified", "verified", "purl"):
            continue
        val = _extract_path(row, source_spec)
        if val is not None and not (isinstance(val, str) and not val.strip()):
            rec[canonical_field] = val.strip() if isinstance(val, str) else val

    return [_validate_canonical(rec)]


def _adapt_defender(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    has_sw = any(
        _first_present(row, k) is not None
        for k in ("SoftwareName", "softwareName", "SoftwareVendor", "softwareVendor", "SoftwareVersion", "softwareVersion", "DiskPaths", "diskPaths")
    )
    has_vuln = _first_present(row, "CveId", "cveId", "cve_id") is not None

    # On /api/machines asset rows, "id" is the device ID. On software/vuln rows, "id" is the record ID.
    if has_sw or has_vuln:
        raw_did = _mapped_or(row, mapping, "device_id", "DeviceId", "deviceId", "MachineId", "machineId", "device_id")
        record_id = _clean_str(_mapped_or(row, mapping, "record_id", "Id", "id", "record_id"))
    else:
        raw_did = _mapped_or(row, mapping, "device_id", "DeviceId", "deviceId", "MachineId", "machineId", "id", "Id", "device_id")
        record_id = _clean_str(_mapped_or(row, mapping, "record_id", "record_id"))

    device_id = _clean_durable_id(raw_did)
    hostname = _clean_hostname(
        _mapped_or(row, mapping, "hostname", "DeviceName", "deviceName", "ComputerDnsName", "computerDnsName", "hostname")
    )
    observed_at = _normalize_observed_at(
        _mapped_or(row, mapping, "observed_at", "Timestamp", "timestamp", "LastSeen", "lastSeen", "ExportDate", "observed_at")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    os_raw = _mapped_or(row, mapping, "os_id", "OSPlatform", "OsPlatform", "osPlatform", "os_id")
    os_id, derived_os_ver = _normalize_os_id(os_raw)
    os_version_id = _clean_str(
        _mapped_or(row, mapping, "os_version_id", "OSVersion", "OsVersion", "osVersion", "osVersionInfo", "os_version_id")
    ) or derived_os_ver
    arch = _normalize_arch(
        _mapped_or(row, mapping, "architecture", "OSArchitecture", "OsArchitecture", "osArchitecture", "osProcessor", "architecture")
    )
    aad_id = _clean_durable_id(_first_present(row, "AadDeviceId", "aadDeviceId"))

    if has_vuln:
        cve_id = _clean_str(_first_present(row, "CveId", "cveId", "cve_id"))
        sw_name = _clean_str(_first_present(row, "SoftwareName", "softwareName"))
        sw_ver = _clean_str(_first_present(row, "SoftwareVersion", "softwareVersion"))
        sw_vendor = _clean_str(_first_present(row, "SoftwareVendor", "softwareVendor"))
        rec = _base_record(
            "external_finding",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=record_id,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        rec["scanner"] = "defender"
        rec["advisory_id"] = cve_id
        rec["finding_id"] = record_id or cve_id
        rec["name"] = _clean_str(_first_present(row, "VulnerabilityTitle", "title")) or sw_name or cve_id
        rec["status"] = (_clean_str(_first_present(row, "Status", "status")) or "open").lower()
        sev = _clean_str(_first_present(row, "VulnerabilitySeverityLevel", "severity", "Severity"))
        if sev:
            rec["severity"] = sev.lower()
        if sw_name:
            rec["product_name"] = sw_name
        if sw_ver:
            rec["product_version"] = sw_ver
        if sw_vendor:
            rec["vendor"] = sw_vendor
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    if has_sw:
        rec = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=record_id,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        name = _clean_str(_mapped_or(row, mapping, "name", "SoftwareName", "softwareName", "name"))
        version = _clean_str(_mapped_or(row, mapping, "version", "SoftwareVersion", "softwareVersion", "version"))
        vendor = _clean_str(_mapped_or(row, mapping, "vendor", "SoftwareVendor", "softwareVendor", "vendor"))
        purl = _clean_str(_mapped_or(row, mapping, "purl", "Purl", "purl"))
        cpes = _normalize_cpes(_mapped_or(row, mapping, "cpes", "Cpes", "cpes", "Cpe", "cpe"))
        primary_path, locations = _normalize_paths(
            _mapped_or(row, mapping, "path", "DiskPaths", "diskPaths", "DiskPath", "diskPath", "path")
        )
        inst_id = _clean_str(_mapped_or(row, mapping, "installation_id", "InstallationId", "installation_id"))

        if name:
            rec["name"] = name
        if version:
            rec["version"] = version
        if vendor:
            rec["vendor"] = vendor
        if purl:
            rec["purl"] = purl
        if cpes:
            rec["cpes"] = cpes
        if primary_path:
            rec["path"] = primary_path
        if len(locations) > 1:
            rec["locations"] = locations
        if inst_id:
            rec["installation_id"] = inst_id

        # Preserve missing-CPE scope indicator from the complementary Defender export.
        missing_cpe_raw = _first_present(row, "MissingCpe", "missingCpe", "missing_cpe")
        has_cpe_raw = _first_present(row, "HasCpe", "hasCpe", "has_cpe")
        cpe_status = (_clean_str(_first_present(row, "CpeStatus", "cpeStatus", "ExportScope", "exportScope")) or "").lower()
        if (
            _as_bool_strict(missing_cpe_raw) is True
            or _as_bool_strict(has_cpe_raw) is False
            or cpe_status in ("missing", "missing_cpe", "no_cpe")
        ):
            rec["missing_cpe"] = True

        eos = _clean_str(_first_present(row, "EndOfSupportStatus", "endOfSupportStatus"))
        if eos:
            rec["end_of_support_status"] = eos
        if aad_id:
            rec["azure_ad_device_id"] = aad_id

        rec["type"] = _clean_str(_mapped_or(row, mapping, "type", "type")) or _ecosystem_from_purl(purl) or "binary"
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Defender /api/machines device asset record.
    asset = _base_record(
        "asset",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        record_id=record_id,
        operation=op,
        os_id=os_id,
        os_version_id=os_version_id,
        architecture=arch,
    )
    if aad_id:
        asset["azure_ad_device_id"] = aad_id
    os_build = _clean_str(_first_present(row, "osBuild", "OsBuild"))
    if os_build:
        asset["os_build"] = os_build

    out = [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]

    # Emit local observed IP address only (not NAT lastExternalIpAddress).
    local_ip = _clean_str(_first_present(row, "lastIpAddress", "LastIpAddress"))
    if local_ip and _is_ip_literal(local_ip):
        addr = _base_record(
            "address",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
        )
        addr["address"] = local_ip
        out.append(_validate_canonical(addr))
    return out


def _adapt_intune(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    has_app = any(
        _first_present(row, k) is not None
        for k in ("ApplicationName", "applicationName", "DisplayName", "displayName", "ApplicationVersion", "applicationVersion", "ApplicationId", "AppId")
    )

    if has_app:
        raw_did = _mapped_or(row, mapping, "device_id", "DeviceId", "deviceId", "ManagedDeviceId", "managedDeviceId", "device_id")
        record_id = _clean_str(_mapped_or(row, mapping, "record_id", "ApplicationId", "AppId", "id", "record_id"))
    else:
        raw_did = _mapped_or(row, mapping, "device_id", "DeviceId", "deviceId", "id", "managedDeviceId", "device_id")
        record_id = _clean_str(_mapped_or(row, mapping, "record_id", "record_id"))

    device_id = _clean_durable_id(raw_did)
    hostname = _clean_hostname(_mapped_or(row, mapping, "hostname", "DeviceName", "deviceName", "hostname"))
    observed_at = _normalize_observed_at(
        _mapped_or(
            row,
            mapping,
            "observed_at",
            "LastSyncDateTime",
            "lastSyncDateTime",
            "LastCheckInDateTime",
            "Timestamp",
            "timestamp",
            "observed_at",
        )
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    os_raw = _mapped_or(row, mapping, "os_id", "Platform", "platform", "OperatingSystem", "operatingSystem", "OS", "os_id")
    os_id, derived_ver = _normalize_os_id(os_raw)
    os_version_id = _clean_str(_mapped_or(row, mapping, "os_version_id", "OSVersion", "osVersion", "os_version_id")) or derived_ver
    arch = _normalize_arch(_mapped_or(row, mapping, "architecture", "Architecture", "architecture"))
    aad_id = _clean_durable_id(_first_present(row, "AzureADDeviceId", "azureADDeviceId", "AADDeviceId"))

    if has_app:
        rec = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=record_id,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        name = _clean_str(_mapped_or(row, mapping, "name", "ApplicationName", "applicationName", "DisplayName", "displayName", "name"))
        version = _clean_str(
            _mapped_or(row, mapping, "version", "ApplicationVersion", "applicationVersion", "Version", "version", "ApplicationShortVersion")
        )
        vendor = _clean_str(
            _mapped_or(row, mapping, "vendor", "ApplicationPublisher", "applicationPublisher", "Publisher", "publisher", "vendor")
        )
        inst_id = _clean_str(
            _mapped_or(row, mapping, "installation_id", "ApplicationId", "applicationId", "AppId", "id", "installation_id")
        )
        app_type_raw = (_clean_str(_first_present(row, "ApplicationType", "applicationType", "PlatformType")) or "").lower()
        sw_type = _clean_str(_mapped_or(row, mapping, "type", "type"))
        if not sw_type:
            if app_type_raw in ("msix", "uwp", "appx", "store"):
                sw_type = "msix"
            else:
                sw_type = "binary"

        if name:
            rec["name"] = name
        if version:
            rec["version"] = version
        if vendor:
            rec["vendor"] = vendor
        if inst_id:
            rec["installation_id"] = inst_id
        rec["type"] = sw_type
        if aad_id:
            rec["azure_ad_device_id"] = aad_id
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    asset = _base_record(
        "asset",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        record_id=record_id,
        operation=op,
        os_id=os_id,
        os_version_id=os_version_id,
        architecture=arch,
    )
    if aad_id:
        asset["azure_ad_device_id"] = aad_id
    serial = _clean_durable_id(_first_present(row, "SerialNumber", "serialNumber"))
    if serial:
        asset["product_serial"] = serial
    manuf = _clean_str(_first_present(row, "Manufacturer", "manufacturer"))
    if manuf:
        asset["system_vendor"] = manuf
    model = _clean_str(_first_present(row, "Model", "model"))
    if model:
        asset["product_name"] = model
    return [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]


def _adapt_sccm(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    # Prefer globally unique SMS_Unique_Identifier0 when present, falling back to site-scoped ResourceID.
    sms_guid = _clean_durable_id(_first_present(row, "SMS_Unique_Identifier0", "SMSUniqueIdentifier", "GUID"))
    resource_id = _clean_durable_id(_first_present(row, "ResourceID", "ResourceId", "MachineID"))
    raw_did = _mapped_or(
        row,
        mapping,
        "device_id",
        "SMS_Unique_Identifier0",
        "SMSUniqueIdentifier",
        "ResourceID",
        "ResourceId",
        "MachineID",
        "device_id",
    )
    device_id = _clean_durable_id(raw_did)
    hostname = _clean_hostname(
        _mapped_or(row, mapping, "hostname", "Netbios_Name0", "Name0", "ComputerName", "hostname")
    )
    observed_at = _normalize_utc_observed_at(
        _mapped_or(row, mapping, "observed_at", "TimeStamp", "Timestamp", "LastHardwareScan", "observed_at")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    os_raw = _mapped_or(row, mapping, "os_id", "Operating_System_Name_and0", "Caption0", "OSName", "os_id")
    os_id, derived_ver = _normalize_os_id(os_raw)
    os_version_id = _clean_str(_mapped_or(row, mapping, "os_version_id", "BuildNumber0", "OSVersion0", "os_version_id")) or derived_ver
    arch = _normalize_arch(_mapped_or(row, mapping, "architecture", "SystemType0", "Architecture0", "architecture"))
    smbios = _clean_durable_id(_first_present(row, "SMBIOS_GUID0", "BIOSGUID0", "UUID0"))

    # Patch view (v_GS_QUICK_FIX_ENGINEERING).
    hotfix_id = _clean_str(_first_present(row, "HotFixID0", "HotFixID"))
    if hotfix_id:
        rec = _base_record(
            "patch",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        rec["patch_id"] = hotfix_id
        desc = _clean_str(_first_present(row, "Description0", "Caption0"))
        if desc:
            rec["description"] = desc
        inst_on = _clean_str(_first_present(row, "InstalledOn0"))
        if inst_on:
            rec["installed_at"] = inst_on
        rec["status"] = "installed"
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Software views (v_GS_INSTALLED_SOFTWARE, v_GS_ADD_REMOVE_PROGRAMS, v_GS_ADD_REMOVE_PROGRAMS_64).
    has_sw = any(
        _first_present(row, k) is not None
        for k in ("ProductName0", "ARPDisplayName0", "DisplayName0", "ProductVersion0", "SoftwareCode0", "ProdID0")
    )
    if has_sw:
        rec = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=_clean_str(_mapped_or(row, mapping, "record_id", "SoftwarePropertiesHash0", "InstanceKey", "record_id")),
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        name = _clean_str(_mapped_or(row, mapping, "name", "ProductName0", "ARPDisplayName0", "DisplayName0", "name"))
        version = _clean_str(_mapped_or(row, mapping, "version", "ProductVersion0", "Version0", "version"))
        vendor = _clean_str(_mapped_or(row, mapping, "vendor", "Publisher0", "vendor"))
        path = _clean_str(_mapped_or(row, mapping, "path", "InstalledLocation0", "InstallLocation0", "InstallSource0", "path"))
        inst_id = _clean_str(_mapped_or(row, mapping, "installation_id", "SoftwareCode0", "ProductID0", "ProdID0", "installation_id"))

        if name:
            rec["name"] = name
        if version:
            rec["version"] = version
        if vendor:
            rec["vendor"] = vendor
        if path:
            rec["path"] = path
        if inst_id:
            rec["installation_id"] = inst_id
        rec["type"] = _clean_str(_mapped_or(row, mapping, "type", "type")) or "binary"
        if sms_guid and resource_id and device_id == sms_guid:
            rec["sccm_resource_id"] = resource_id
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Hardware / system asset view (v_R_System).
    asset = _base_record(
        "asset",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        operation=op,
        os_id=os_id,
        os_version_id=os_version_id,
        architecture=arch,
    )
    if smbios:
        asset["product_uuid"] = smbios
    serial = _clean_durable_id(_first_present(row, "SerialNumber0"))
    if serial:
        asset["product_serial"] = serial
    fqdn = _clean_str(_first_present(row, "Full_Domain_Name0"))
    if fqdn and hostname:
        asset["fqdn"] = f"{hostname}.{fqdn}" if "." not in hostname else hostname
    if sms_guid and resource_id and device_id == sms_guid:
        asset["sccm_resource_id"] = resource_id
    out = [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]

    for ip_val in _normalize_str_list(_first_present(row, "IP_Addresses0", "IPAddress0"), split_semicolon=True):
        if _is_ip_literal(ip_val):
            addr = _base_record("address", device_id=device_id, hostname=hostname, observed_at=observed_at, operation=op)
            addr["address"] = ip_val
            out.append(_validate_canonical(addr))
    return out


def _adapt_crowdstrike(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    host_obj = row.get("host") if isinstance(row.get("host"), Mapping) else {}
    has_app = any(
        _first_present(row, k) is not None
        for k in ("installation_paths", "installation_path", "category", "is_suspicious", "is_normalized")
    ) or (bool(host_obj) and _first_present(row, "name") is not None) or (
        _first_present(row, "application_name", "app_name") is not None
    )

    # Durable native device ID: prefer Falcon sensor aid, then Discover host entity id.
    if has_app:
        aid = _clean_durable_id(_first_present(row, "host.aid", "aid", "agent_id"))
        host_entity_id = _clean_durable_id(_first_present(row, "host.id", "host_id"))
        raw_did = _mapped_or(row, mapping, "device_id", "host.aid", "aid", "host.id", "host_id", "device_id")
        record_id = _clean_str(_mapped_or(row, mapping, "record_id", "id", "record_id"))
    else:
        aid = _clean_durable_id(_first_present(row, "aid", "agent_id"))
        host_entity_id = _clean_durable_id(_first_present(row, "id", "host_id"))
        raw_did = _mapped_or(row, mapping, "device_id", "aid", "id", "host_id", "device_id")
        record_id = _clean_str(_mapped_or(row, mapping, "record_id", "record_id"))

    device_id = _clean_durable_id(raw_did)
    hostname = _clean_hostname(_mapped_or(row, mapping, "hostname", "host.hostname", "hostname"))
    observed_at = _normalize_observed_at(
        _mapped_or(
            row,
            mapping,
            "observed_at",
            "last_updated_timestamp",
            "last_used_timestamp",
            "last_seen_timestamp",
            "timestamp",
            "observed_at",
        )
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    os_raw = _mapped_or(row, mapping, "os_id", "host.platform_name", "platform_name", "os_id")
    os_id, derived_ver = _normalize_os_id(os_raw)
    os_version_id = _clean_str(_mapped_or(row, mapping, "os_version_id", "host.os_version", "os_version", "os_version_id")) or derived_ver
    arch_raw = _mapped_or(row, mapping, "architecture", "architectures.0", "architecture", "host.architecture")
    arch = _normalize_arch(arch_raw)

    if has_app:
        rec = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=record_id,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        name = _clean_str(_mapped_or(row, mapping, "name", "name", "application_name", "app_name"))
        version = _clean_str(_mapped_or(row, mapping, "version", "version", "application_version"))
        vendor = _clean_str(_mapped_or(row, mapping, "vendor", "vendor"))
        primary_path, locations = _normalize_paths(
            _mapped_or(row, mapping, "path", "installation_paths", "installation_path", "file_path", "path")
        )
        inst_id = _clean_str(_mapped_or(row, mapping, "installation_id", "id", "installation_id"))

        if name:
            rec["name"] = name
        if version:
            rec["version"] = version
        if vendor:
            rec["vendor"] = vendor
        if primary_path:
            rec["path"] = primary_path
        if len(locations) > 1:
            rec["locations"] = locations
        if inst_id:
            rec["installation_id"] = inst_id
        if aid and host_entity_id and device_id != host_entity_id:
            rec["discover_host_id"] = host_entity_id
        rec["type"] = _clean_str(_mapped_or(row, mapping, "type", "type")) or "binary"
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # CrowdStrike Discover host entity.
    asset = _base_record(
        "asset",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        record_id=record_id,
        operation=op,
        os_id=os_id,
        os_version_id=os_version_id,
        architecture=arch,
    )
    serial = _clean_durable_id(_first_present(row, "serial_number"))
    if serial:
        asset["product_serial"] = serial
    manuf = _clean_str(_first_present(row, "system_manufacturer"))
    if manuf:
        asset["system_vendor"] = manuf
    model = _clean_str(_first_present(row, "system_product_name"))
    if model:
        asset["product_name"] = model
    kernel = _clean_str(_first_present(row, "kernel_version"))
    if kernel:
        asset["kernel_release"] = kernel
    if aid and host_entity_id and device_id != host_entity_id:
        asset["discover_host_id"] = host_entity_id

    out = [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]

    ifaces = row.get("network_interfaces")
    if isinstance(ifaces, list):
        for iface in ifaces:
            if not isinstance(iface, Mapping):
                continue
            lip = _clean_str(iface.get("local_ip"))
            if lip and _is_ip_literal(lip):
                addr = _base_record("address", device_id=device_id, hostname=hostname, observed_at=observed_at, operation=op)
                addr["address"] = lip
                mac = _clean_str(iface.get("mac_address"))
                if mac:
                    addr["mac"] = mac
                iname = _clean_str(iface.get("interface_alias"))
                if iname:
                    addr["interface"] = iname
                out.append(_validate_canonical(addr))
    return out


def _adapt_tanium(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    raw_did = _mapped_or(
        row,
        mapping,
        "device_id",
        "computer_id",
        "Computer ID",
        "eid",
        "EID",
        "tanium_client_id",
        "asset_id",
        "id",
        "device_id",
    )
    device_id = _clean_durable_id(raw_did)
    hostname = _clean_hostname(
        _mapped_or(row, mapping, "hostname", "computer_name", "Computer Name", "hostname")
    )
    observed_at = _normalize_observed_at(
        _mapped_or(row, mapping, "observed_at", "last_seen", "Last Seen", "updated_at", "timestamp", "observed_at")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    os_raw = _mapped_or(row, mapping, "os_id", "os_platform", "OS Platform", "operating_system", "Operating System", "os_id")
    os_id, derived_ver = _normalize_os_id(os_raw)
    os_version_id = _clean_str(_mapped_or(row, mapping, "os_version_id", "os_version", "OS Version", "os_version_id")) or derived_ver
    arch = _normalize_arch(_mapped_or(row, mapping, "architecture", "architecture", "Architecture"))

    # Nested Tanium Asset object carrying installed_applications list.
    if isinstance(row.get("installed_applications"), list):
        asset = _base_record(
            "asset",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        serial = _clean_durable_id(_first_present(row, "serial_number", "Serial Number"))
        if serial:
            asset["product_serial"] = serial
        out: List[Dict[str, Any]] = [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]
        for ip_val in _normalize_str_list(_first_present(row, "ip_addresses", "ip_address")):
            if _is_ip_literal(ip_val):
                addr = _base_record("address", device_id=device_id, hostname=hostname, observed_at=observed_at, operation=op)
                addr["address"] = ip_val
                out.append(_validate_canonical(addr))
        for app in row["installed_applications"]:
            if not isinstance(app, Mapping):
                continue
            sw = _base_record(
                "software",
                device_id=device_id,
                hostname=hostname,
                observed_at=observed_at,
                operation=op,
                os_id=os_id,
                os_version_id=os_version_id,
                architecture=arch,
            )
            name = _clean_str(_first_present(app, "name", "Name"))
            ver = _clean_str(_first_present(app, "version", "Version"))
            vendor = _clean_str(_first_present(app, "vendor", "Vendor", "publisher"))
            path = _clean_str(_first_present(app, "install_path", "path"))
            if name:
                sw["name"] = name
            if ver:
                sw["version"] = ver
            if vendor:
                sw["vendor"] = vendor
            if path:
                sw["path"] = path
            sw["type"] = "binary"
            out.append(_validate_canonical(sw))
        return out

    # Tanium Open Ports sensor.
    if _first_present(row, "Local Port", "local_port", "port") is not None:
        rec = _base_record(
            "listener",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        rec["port"] = _normalize_port(_mapped_or(row, mapping, "port", "Local Port", "local_port", "port"))
        proto = _normalize_protocol(_mapped_or(row, mapping, "protocol", "Protocol", "protocol"))
        if proto:
            rec["protocol"] = proto
        addr_val = _clean_str(_mapped_or(row, mapping, "address", "Local Address", "local_address", "address"))
        if addr_val:
            rec["address"] = addr_val
        exe = _clean_str(_mapped_or(row, mapping, "executable", "Process Path", "process_path", "Process", "executable"))
        if exe:
            rec["executable"] = exe
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Tanium Patch.
    patch_id = _clean_str(_first_present(row, "Patch ID", "patch_id", "kb_id", "KB ID"))
    if patch_id:
        rec = _base_record(
            "patch",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        rec["patch_id"] = patch_id
        pname = _clean_str(_first_present(row, "Title", "title", "Name", "name"))
        if pname:
            rec["name"] = pname
        pstatus = _clean_str(_first_present(row, "Status", "status"))
        if pstatus:
            rec["status"] = pstatus.lower()
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Tanium Installed Applications flat row.
    has_sw = any(
        _first_present(row, k) is not None
        for k in ("Name", "application_name", "name", "Version", "application_version", "version")
    )
    if has_sw:
        rec = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=_clean_str(_mapped_or(row, mapping, "record_id", "record_id")),
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        name = _clean_str(_mapped_or(row, mapping, "name", "Name", "application_name", "name"))
        ver = _clean_str(_mapped_or(row, mapping, "version", "Version", "application_version", "version"))
        vendor = _clean_str(_mapped_or(row, mapping, "vendor", "Vendor", "publisher", "vendor"))
        path = _clean_str(_mapped_or(row, mapping, "path", "Install Path", "install_path", "path"))
        if name:
            rec["name"] = name
        if ver:
            rec["version"] = ver
        if vendor:
            rec["vendor"] = vendor
        if path:
            rec["path"] = path
        rec["type"] = _clean_str(_mapped_or(row, mapping, "type", "type")) or "binary"
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    asset = _base_record(
        "asset",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        operation=op,
        os_id=os_id,
        os_version_id=os_version_id,
        architecture=arch,
    )
    serial = _clean_durable_id(_first_present(row, "serial_number", "Serial Number"))
    if serial:
        asset["product_serial"] = serial
    return [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]


def _adapt_servicenow(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    is_sw_install = any(
        k in row for k in ("installed_on", "installed_on.sys_id", "ci_sys_id", "install_directory", "software", "display_name")
    ) and not ("ip_address" in row and "installed_on" not in row and "ci_sys_id" not in row)

    observed_at = _normalize_utc_observed_at(
        _mapped_or(row, mapping, "observed_at", "sys_updated_on", "last_scanned", "last_discovered", "observed_at")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    if is_sw_install:
        inst_on_val, inst_on_disp = _sn_ref(_first_present(row, "installed_on"))
        raw_did = _mapped_or(
            row,
            mapping,
            "device_id",
            "installed_on.sys_id",
            "ci_sys_id",
            "device_id",
        ) or inst_on_val
        device_id = _clean_durable_id(raw_did)
        hostname = _clean_hostname(
            _mapped_or(row, mapping, "hostname", "installed_on.name", "host_name", "hostname") or inst_on_disp
        )
        record_id = _clean_str(_mapped_or(row, mapping, "record_id", "sys_id", "record_id"))

        sw_val, sw_disp = _sn_ref(_first_present(row, "software"))
        pub_val, pub_disp = _sn_ref(_first_present(row, "publisher", "manufacturer", "vendor"))

        rec = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=record_id,
            operation=op,
        )
        name = _clean_str(_mapped_or(row, mapping, "name", "display_name", "software.name", "name")) or sw_disp
        ver = _clean_str(_mapped_or(row, mapping, "version", "version", "software.version"))
        vendor = _clean_str(_mapped_or(row, mapping, "vendor", "vendor")) or pub_disp or pub_val
        path = _clean_str(_mapped_or(row, mapping, "path", "install_directory", "install_path", "path"))
        inst_id = _clean_str(_mapped_or(row, mapping, "installation_id", "sys_id", "installation_id"))

        if name:
            rec["name"] = name
        if ver:
            rec["version"] = ver
        if vendor:
            rec["vendor"] = vendor
        if path:
            rec["path"] = path
        if inst_id:
            rec["installation_id"] = inst_id
        if sw_val and sw_disp:
            rec["software_model_id"] = sw_val
        rec["type"] = _clean_str(_mapped_or(row, mapping, "type", "type")) or "binary"
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # CMDB CI computer / server record.
    raw_did = _mapped_or(row, mapping, "device_id", "sys_id", "device_id")
    device_id = _clean_durable_id(raw_did)
    hostname = _clean_hostname(_mapped_or(row, mapping, "hostname", "host_name", "name", "hostname"))
    os_val, os_disp = _sn_ref(_first_present(row, "os", "operating_system"))
    os_id, derived_ver = _normalize_os_id(os_disp or os_val)
    os_version_id = _clean_str(_mapped_or(row, mapping, "os_version_id", "os_version", "os_version_id")) or derived_ver
    arch = _normalize_arch(_mapped_or(row, mapping, "architecture", "os_architecture", "cpu_type", "architecture"))

    asset = _base_record(
        "asset",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        record_id=device_id,
        operation=op,
        os_id=os_id,
        os_version_id=os_version_id,
        architecture=arch,
    )
    if os_disp or os_val:
        asset["os_pretty_name"] = os_disp or os_val
    fqdn = _clean_str(_first_present(row, "fqdn"))
    if fqdn:
        asset["fqdn"] = fqdn
    serial = _clean_durable_id(_first_present(row, "serial_number"))
    if serial:
        asset["product_serial"] = serial
    corr_id = _clean_durable_id(_first_present(row, "correlation_id", "object_id"))
    if corr_id:
        asset["correlation_id"] = corr_id
    manuf_val, manuf_disp = _sn_ref(_first_present(row, "manufacturer"))
    if manuf_disp or manuf_val:
        asset["system_vendor"] = manuf_disp or manuf_val
    model_val, model_disp = _sn_ref(_first_present(row, "model_id", "model_number"))
    if model_disp or model_val:
        asset["product_name"] = model_disp or model_val

    out = [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]
    ip_val = _clean_str(_first_present(row, "ip_address"))
    if ip_val and _is_ip_literal(ip_val):
        addr = _base_record("address", device_id=device_id, hostname=hostname, observed_at=observed_at, operation=op)
        addr["address"] = ip_val
        mac = _clean_str(_first_present(row, "mac_address"))
        if mac:
            addr["mac"] = mac
        out.append(_validate_canonical(addr))
    return out


def _normalize_tenable_status(val: Any) -> str:
    s = (_clean_str(val) or "open").lower()
    mapping = {
        "open": "open",
        "new": "open",
        "active": "open",
        "reopened": "reopened",
        "re-opened": "reopened",
        "fixed": "fixed",
        "resolved": "fixed",
        "closed": "fixed",
    }
    return mapping.get(s, s)


def _adapt_tenable(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    is_finding = any(
        _first_present(row, k) is not None
        for k in ("plugin.id", "plugin_id", "pluginID", "finding_id", "plugin.cve", "cve")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    if is_finding:
        raw_did = _mapped_or(
            row,
            mapping,
            "device_id",
            "asset.uuid",
            "asset.agent_uuid",
            "asset_uuid",
            "host_uuid",
            "agent_uuid",
            "device_id",
        )
        device_id = _clean_durable_id(raw_did)
        hostname = _clean_hostname(
            _mapped_or(row, mapping, "hostname", "asset.hostname", "asset.fqdn", "hostname", "dns_name")
        )
        observed_at = _normalize_observed_at(
            _mapped_or(row, mapping, "observed_at", "last_found", "lastSeen", "timestamp", "observed_at")
        )
        plugin_id = _clean_str(_first_present(row, "plugin.id", "plugin_id", "pluginID"))
        finding_id = _clean_str(
            _mapped_or(row, mapping, "finding_id", "finding_id", "uuid", "id")
        ) or (f"plugin:{plugin_id}" if plugin_id else None)
        record_id = _clean_str(_mapped_or(row, mapping, "record_id", "finding_id", "uuid", "id", "record_id")) or finding_id
        name = _clean_str(_mapped_or(row, mapping, "name", "plugin.name", "plugin_name", "pluginName", "name"))
        status = _normalize_tenable_status(_mapped_or(row, mapping, "status", "state", "status"))
        sev = _clean_str(_first_present(row, "severity", "plugin.risk_factor"))
        cvss = _first_present(row, "plugin.cvss3_base_score", "cvss3_base_score", "plugin.cvss_base_score", "cvss_base_score")
        port_raw = _first_present(row, "port.port", "port")
        proto_raw = _first_present(row, "port.protocol", "protocol")
        cpes = _normalize_cpes(_first_present(row, "plugin.cpe", "cpe", "cpes"))
        first_seen = _normalize_observed_at(_first_present(row, "first_found", "firstSeen"))
        last_seen = _normalize_observed_at(_first_present(row, "last_found", "lastSeen"))
        output = _clean_str(_first_present(row, "output", "plugin_output"))

        os_list = _normalize_str_list(_first_present(row, "asset.operating_system", "operating_system"))
        os_id, os_ver = _normalize_os_id(os_list[0]) if os_list else (None, None)

        cves = _extract_cves(_mapped_or(row, mapping, "advisory_id", "plugin.cve", "cve", "cves"))
        targets = cves if cves else [None]

        out: List[Dict[str, Any]] = []
        for cve in targets:
            rec = _base_record(
                "external_finding",
                device_id=device_id,
                hostname=hostname,
                observed_at=observed_at,
                record_id=record_id,
                operation=op,
                os_id=os_id,
                os_version_id=os_ver,
            )
            rec["scanner"] = "tenable"
            if cve:
                rec["advisory_id"] = cve
            if finding_id:
                rec["finding_id"] = finding_id
            if plugin_id:
                rec["plugin_id"] = plugin_id
            if name:
                rec["name"] = name
            rec["status"] = status
            if sev:
                rec["severity"] = sev.lower()
            if cvss is not None and not isinstance(cvss, bool):
                rec["cvss"] = cvss
            if port_raw is not None:
                p = _normalize_port(port_raw, allow_zero=True)
                if p and p > 0:
                    rec["port"] = p
            if proto_raw:
                rec["protocol"] = _normalize_protocol(proto_raw)
            if cpes:
                rec["cpes"] = cpes
            if first_seen is not None:
                rec["first_seen"] = first_seen
            if last_seen is not None:
                rec["last_seen"] = last_seen
            if output:
                rec["output"] = output
            out.append(_validate_canonical(_apply_mapping_overrides(rec, row, mapping, skip_fields=("advisory_id",))))
        return out

    # Tenable asset export (/assets/export).
    raw_did = _mapped_or(row, mapping, "device_id", "id", "uuid", "agent_uuid", "asset_uuid", "device_id")
    device_id = _clean_durable_id(raw_did)
    hostnames = _normalize_str_list(_first_present(row, "hostnames", "fqdns", "hostname", "netbios_names"))
    hostname = _clean_hostname(_mapped_or(row, mapping, "hostname", "hostname") or (hostnames[0] if hostnames else None))
    observed_at = _normalize_observed_at(
        _mapped_or(row, mapping, "observed_at", "updated_at", "last_seen", "last_authenticated_scan_date", "observed_at")
    )
    os_list = _normalize_str_list(_first_present(row, "operating_systems", "operating_system"))
    os_id, os_ver = _normalize_os_id(os_list[0]) if os_list else (None, None)

    asset = _base_record(
        "asset",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        operation=op,
        os_id=os_id,
        os_version_id=os_ver,
    )
    if os_list:
        asset["os_pretty_name"] = os_list[0]
    fqdns = _normalize_str_list(_first_present(row, "fqdns"))
    if fqdns:
        asset["fqdn"] = fqdns[0]
    agent_uuid = _clean_durable_id(_first_present(row, "agent_uuid"))
    if agent_uuid and agent_uuid != device_id:
        asset["agent_id"] = agent_uuid
    aws_id = _clean_durable_id(_first_present(row, "aws_ec2_instance_id"))
    if aws_id:
        asset["cloud_instance_id"] = aws_id

    out = [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]
    for ip_val in _normalize_str_list(_first_present(row, "ipv4s", "ipv4")) + _normalize_str_list(_first_present(row, "ipv6s", "ipv6")):
        if _is_ip_literal(ip_val):
            addr = _base_record("address", device_id=device_id, hostname=hostname, observed_at=observed_at, operation=op)
            addr["address"] = ip_val
            out.append(_validate_canonical(addr))

    for sw_cpe in _normalize_cpes(_first_present(row, "installed_software")):
        sw = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_ver,
        )
        cpe_vendor, cpe_product, cpe_version = _parse_cpe_identity(sw_cpe)
        if cpe_vendor:
            sw["vendor"] = cpe_vendor
        if cpe_product:
            sw["name"] = cpe_product
        if cpe_version:
            sw["version"] = cpe_version
        sw["cpes"] = [sw_cpe]
        sw["type"] = "binary"
        out.append(_validate_canonical(sw))
    return out


def _normalize_qualys_status(val: Any) -> str:
    s = (_clean_str(val) or "open").lower()
    mapping = {
        "new": "new",
        "active": "open",
        "re-opened": "reopened",
        "reopened": "reopened",
        "fixed": "fixed",
    }
    return mapping.get(s, s)


def _qualys_detection_to_findings(
    det: Mapping[str, Any],
    device_id: Optional[str],
    hostname: Optional[str],
    default_observed_at: Optional[Union[int, float, str]],
    op: str,
    os_id: Optional[str],
    os_ver: Optional[str],
    row_for_mapping: Mapping[str, Any],
    mapping: Dict[str, str],
) -> List[Dict[str, Any]]:
    qid = _clean_str(_first_present(det, "QID", "qid"))
    uniq_id = _clean_str(_first_present(det, "UNIQUE_VULN_ID", "uniqueVulnId", "finding_id"))
    finding_id = uniq_id or (f"QID-{qid}" if qid else None)
    name = _clean_str(_first_present(det, "TITLE", "title", "VULN_NAME", "name")) or (f"QID-{qid}" if qid else None)
    status = _normalize_qualys_status(_first_present(det, "STATUS", "status"))
    sev = _clean_str(_first_present(det, "SEVERITY", "severity"))
    obs = _normalize_observed_at(
        _first_present(det, "LAST_FOUND_DATETIME", "lastFound", "LAST_TEST_DATETIME", "LAST_SCAN_DATETIME")
    ) or default_observed_at
    first_seen = _normalize_observed_at(_first_present(det, "FIRST_FOUND_DATETIME", "firstFound"))
    last_seen = _normalize_observed_at(_first_present(det, "LAST_FOUND_DATETIME", "lastFound"))
    port_raw = _first_present(det, "PORT", "port")
    proto_raw = _first_present(det, "PROTOCOL", "protocol")
    output = _clean_str(_first_present(det, "RESULTS", "results", "output"))
    cves = _extract_cves(_first_present(det, "CVE", "CVE_ID", "CVE_LIST", "cves", "cve"))

    targets = cves if cves else [None]
    out: List[Dict[str, Any]] = []
    for cve in targets:
        rec = _base_record(
            "external_finding",
            device_id=device_id,
            hostname=hostname,
            observed_at=obs,
            record_id=uniq_id or finding_id,
            operation=op,
            os_id=os_id,
            os_version_id=os_ver,
        )
        rec["scanner"] = "qualys"
        if cve:
            rec["advisory_id"] = cve
        if finding_id:
            rec["finding_id"] = finding_id
        if qid:
            rec["qid"] = qid
        if name:
            rec["name"] = name
        rec["status"] = status
        if sev:
            rec["severity"] = sev.lower()
        if port_raw is not None:
            p = _normalize_port(port_raw, allow_zero=True)
            if p and p > 0:
                rec["port"] = p
        if proto_raw:
            rec["protocol"] = _normalize_protocol(proto_raw)
        if first_seen is not None:
            rec["first_seen"] = first_seen
        if last_seen is not None:
            rec["last_seen"] = last_seen
        if output:
            rec["output"] = output
        out.append(_validate_canonical(_apply_mapping_overrides(rec, row_for_mapping, mapping, skip_fields=("advisory_id",))))
    return out


def _adapt_qualys(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    raw_did = _mapped_or(
        row,
        mapping,
        "device_id",
        "AGENT_ID",
        "agentId",
        "QG_HOSTID",
        "HOST_ID",
        "hostId",
        "ASSET_ID",
        "assetId",
        "ID",
        "device_id",
    )
    device_id = _clean_durable_id(raw_did)
    hostname = _clean_hostname(
        _mapped_or(row, mapping, "hostname", "DNS", "dnsName", "NETBIOS", "netbiosName", "hostname", "hostName")
    )
    observed_at = _normalize_observed_at(
        _mapped_or(
            row,
            mapping,
            "observed_at",
            "LAST_SCAN_DATETIME",
            "LAST_VM_SCANNED_DATE",
            "LAST_FOUND_DATETIME",
            "lastScanDate",
            "timestamp",
            "observed_at",
        )
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))
    os_raw = _mapped_or(row, mapping, "os_id", "OS", "operatingSystem", "os", "os_id")
    os_id, os_ver = _normalize_os_id(os_raw)

    # Nested Qualys host object containing detections and/or CSAM softwareList.
    det_container = row.get("DETECTION_LIST") or row.get("detections")
    sw_container = row.get("softwareList") or row.get("softwareListData")
    if det_container is not None or sw_container is not None:
        asset = _base_record(
            "asset",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_ver,
        )
        if os_raw:
            asset["os_pretty_name"] = _clean_str(os_raw)
        out: List[Dict[str, Any]] = [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]

        ip_val = _clean_str(_first_present(row, "IP", "address", "ip"))
        if ip_val and _is_ip_literal(ip_val):
            addr = _base_record("address", device_id=device_id, hostname=hostname, observed_at=observed_at, operation=op)
            addr["address"] = ip_val
            out.append(_validate_canonical(addr))

        # Software inventory records (CSAM) stay strictly separate from external findings.
        sw_items: List[Any] = []
        if isinstance(sw_container, list):
            sw_items = sw_container
        elif isinstance(sw_container, Mapping) and isinstance(sw_container.get("software"), list):
            sw_items = sw_container["software"]
        for sw_item in sw_items:
            if not isinstance(sw_item, Mapping):
                continue
            sw = _base_record(
                "software",
                device_id=device_id,
                hostname=hostname,
                observed_at=observed_at,
                operation=op,
                os_id=os_id,
                os_version_id=os_ver,
            )
            sname = _clean_str(_first_present(sw_item, "name", "productName", "product"))
            sver = _clean_str(_first_present(sw_item, "version"))
            svendor = _clean_str(_first_present(sw_item, "publisher", "vendor"))
            spath = _clean_str(_first_present(sw_item, "installPath", "path"))
            if sname:
                sw["name"] = sname
            if sver:
                sw["version"] = sver
            if svendor:
                sw["vendor"] = svendor
            if spath:
                sw["path"] = spath
            sw["type"] = "binary"
            out.append(_validate_canonical(sw))

        # External findings (VMDR detections).
        dets: List[Any] = []
        if isinstance(det_container, list):
            dets = det_container
        elif isinstance(det_container, Mapping):
            raw_d = det_container.get("DETECTION")
            if isinstance(raw_d, list):
                dets = raw_d
            elif isinstance(raw_d, Mapping):
                dets = [raw_d]
        for det in dets:
            if isinstance(det, Mapping):
                out.extend(
                    _qualys_detection_to_findings(
                        det, device_id, hostname, observed_at, op, os_id, os_ver, row, mapping
                    )
                )
        return out

    # Flat Qualys VMDR detection row.
    if _first_present(row, "QID", "qid", "UNIQUE_VULN_ID", "uniqueVulnId") is not None:
        return _qualys_detection_to_findings(
            row, device_id, hostname, observed_at, op, os_id, os_ver, row, mapping
        )

    # Flat Qualys CSAM software row.
    if _first_present(row, "productName", "softwareName", "name", "version") is not None:
        sw = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=_clean_str(_mapped_or(row, mapping, "record_id", "softwareId", "record_id")),
            operation=op,
            os_id=os_id,
            os_version_id=os_ver,
        )
        name = _clean_str(_mapped_or(row, mapping, "name", "productName", "softwareName", "name"))
        ver = _clean_str(_mapped_or(row, mapping, "version", "version"))
        vendor = _clean_str(_mapped_or(row, mapping, "vendor", "publisher", "vendor"))
        path = _clean_str(_mapped_or(row, mapping, "path", "installPath", "path"))
        if name:
            sw["name"] = name
        if ver:
            sw["version"] = ver
        if vendor:
            sw["vendor"] = vendor
        if path:
            sw["path"] = path
        sw["type"] = _clean_str(_mapped_or(row, mapping, "type", "type")) or "binary"
        return [_validate_canonical(_apply_mapping_overrides(sw, row, mapping))]

    asset = _base_record(
        "asset",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        operation=op,
        os_id=os_id,
        os_version_id=os_ver,
    )
    return [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]


def _adapt_osquery(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    cols = row.get("columns") if isinstance(row.get("columns"), Mapping) else row
    decs = row.get("decorations") if isinstance(row.get("decorations"), Mapping) else {}
    query_name = (_clean_str(row.get("name")) or _clean_str(row.get("table")) or "").lower()

    raw_did = _mapped_or(
        row,
        mapping,
        "device_id",
        "hostIdentifier",
        "host_identifier",
        "decorations.host_uuid",
        "decorations.uuid",
        "columns.uuid",
        "host_uuid",
        "uuid",
        "device_id",
    )
    device_id = _clean_durable_id(raw_did)
    hostname = _clean_hostname(
        _mapped_or(
            row,
            mapping,
            "hostname",
            "decorations.hostname",
            "columns.hostname",
            "columns.computer_name",
            "hostname",
            "computer_name",
        )
    )
    observed_at = _normalize_observed_at(
        _mapped_or(row, mapping, "observed_at", "unixTime", "unix_time", "timestamp", "observed_at")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "action", "operation"))

    os_raw = _mapped_or(row, mapping, "os_id", "decorations.os_id", "decorations.platform", "columns.platform", "os_id")
    os_id, derived_ver = _normalize_os_id(os_raw)
    os_version_id = _clean_str(
        _mapped_or(row, mapping, "os_version_id", "decorations.os_version", "columns.os_version", "os_version_id")
    ) or derived_ver
    arch = _normalize_arch(
        _mapped_or(row, mapping, "architecture", "columns.arch", "columns.cpu_type", "decorations.arch", "architecture")
    )

    # Listening ports table.
    if "listening_port" in query_name or (
        "port" in cols and ("protocol" in cols or "address" in cols) and "hotfix_id" not in cols
    ):
        rec = _base_record(
            "listener",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        rec["port"] = _normalize_port(_first_present(cols, "port"))
        proto = _normalize_protocol(_first_present(cols, "protocol"))
        if proto:
            rec["protocol"] = proto
        addr = _clean_str(_first_present(cols, "address"))
        if addr:
            rec["address"] = addr
        exe = _clean_str(_first_present(cols, "path", "executable", "process_path"))
        if exe:
            rec["executable"] = exe
        pid = _normalize_nonneg_int(_first_present(cols, "pid"), "pid")
        if pid is not None:
            rec["pid"] = pid
        uid = _clean_str(_first_present(cols, "uid"))
        if uid:
            rec["user"] = uid
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Interface addresses table.
    if "interface_address" in query_name or ("address" in cols and "interface" in cols and "port" not in cols):
        rec = _base_record(
            "address",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
        )
        rec["address"] = _clean_str(_first_present(cols, "address"))
        iface = _clean_str(_first_present(cols, "interface"))
        if iface:
            rec["interface"] = iface
        mac = _clean_str(_first_present(cols, "mac"))
        if mac:
            rec["mac"] = mac
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Windows patches table.
    if "patch" in query_name or "hotfix_id" in cols:
        rec = _base_record(
            "patch",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        rec["patch_id"] = _clean_str(_first_present(cols, "hotfix_id", "patch_id"))
        desc = _clean_str(_first_present(cols, "description", "caption"))
        if desc:
            rec["description"] = desc
        inst_on = _clean_str(_first_present(cols, "installed_on"))
        if inst_on:
            rec["installed_at"] = inst_on
        rec["status"] = "installed"
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Docker / containerd containers table.
    if "container" in query_name or ("image" in cols and "image_id" in cols):
        rec = _base_record(
            "container",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
        )
        cid = _clean_str(_first_present(cols, "id", "container_id"))
        cname = _clean_str(_first_present(cols, "name", "container_name"))
        img = _clean_str(_first_present(cols, "image", "image_ref"))
        img_id = _clean_str(_first_present(cols, "image_id", "image_digest"))
        state = _clean_str(_first_present(cols, "state", "status"))
        if cid:
            rec["container_id"] = cid
        if cname:
            rec["container_name"] = cname.lstrip("/")
        if img:
            rec["image_ref"] = img
        if img_id:
            rec["image_digest"] = img_id
        if state:
            rec["state"] = state.lower()
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Process memory map / loaded libraries.
    if "memory_map" in query_name or "shared_module" in query_name:
        rec = _base_record(
            "library",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
        )
        path = _clean_str(_first_present(cols, "path"))
        if path:
            rec["path"] = path
        exe = _clean_str(_first_present(cols, "executable"))
        if exe:
            rec["executable"] = exe
        pid = _normalize_nonneg_int(_first_present(cols, "pid"), "pid")
        if pid is not None:
            rec["pid"] = pid
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # System info / os_version asset row.
    if "system_info" in query_name or "os_version" in query_name or (
        any(k in cols for k in ("hardware_serial", "hardware_model", "cpu_brand")) and "version" not in cols
    ):
        asset = _base_record(
            "asset",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_version_id,
            architecture=arch,
        )
        serial = _clean_durable_id(_first_present(cols, "hardware_serial"))
        if serial:
            asset["product_serial"] = serial
        puuid = _clean_durable_id(_first_present(cols, "uuid"))
        if puuid:
            asset["product_uuid"] = puuid
        vendor = _clean_str(_first_present(cols, "hardware_vendor"))
        if vendor:
            asset["system_vendor"] = vendor
        model = _clean_str(_first_present(cols, "hardware_model"))
        if model:
            asset["product_name"] = model
        return [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]

    # Software package / program / app tables.
    sw_type = "binary"
    if "deb_package" in query_name or ("source" in cols and "maintainer" in cols):
        sw_type = "deb"
    elif "rpm_package" in query_name or ("release" in cols and "source_rpm" in cols):
        sw_type = "rpm"
    elif "apk_package" in query_name:
        sw_type = "apk"
    elif "python_package" in query_name:
        sw_type = "python"
    elif "npm_package" in query_name:
        sw_type = "npm"
    elif "homebrew_package" in query_name:
        sw_type = "homebrew"
    elif "chocolatey_package" in query_name:
        sw_type = "chocolatey"

    rec = _base_record(
        "software",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        operation=op,
        os_id=os_id,
        os_version_id=os_version_id,
        architecture=arch,
    )
    name = _clean_str(_first_present(cols, "name"))
    ver = _clean_str(_first_present(cols, "version", "bundle_short_version", "bundle_version"))
    if sw_type == "rpm" and ver:
        rel = _clean_str(_first_present(cols, "release"))
        epoch = _clean_str(_first_present(cols, "epoch"))
        if rel and f"-{rel}" not in ver:
            ver = f"{ver}-{rel}"
        if epoch and epoch != "0" and ":" not in ver:
            ver = f"{epoch}:{ver}"
    vendor = _clean_str(_first_present(cols, "publisher", "vendor", "maintainer"))
    path = _clean_str(_first_present(cols, "install_location", "path"))
    inst_id = _clean_str(_first_present(cols, "identifying_number", "bundle_identifier"))
    source_pkg = _clean_str(_first_present(cols, "source", "source_rpm"))

    if name:
        rec["name"] = name
    if ver:
        rec["version"] = ver
    if vendor:
        rec["vendor"] = vendor
    if path:
        rec["path"] = path
    if inst_id:
        rec["installation_id"] = inst_id
    if source_pkg:
        rec["source_package"] = source_pkg
    rec["type"] = sw_type
    return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]


def _cdx_props(props: Any) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    if not isinstance(props, list):
        return out
    for item in props:
        if isinstance(item, Mapping):
            name = _clean_str(item.get("name"))
            val = _clean_str(item.get("value"))
            if name and val is not None:
                out.setdefault(name, []).append(val)
    return out


def _cdx_flatten_components(components: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(components, list):
        return out
    stack = list(reversed(components))
    while stack:
        comp = stack.pop()
        if not isinstance(comp, dict):
            continue
        out.append(comp)
        nested = comp.get("components")
        if isinstance(nested, list) and nested:
            stack.extend(reversed(nested))
    return out


def _adapt_cyclonedx(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    meta = row.get("metadata") if isinstance(row.get("metadata"), Mapping) else {}
    meta_props = _cdx_props(meta.get("properties"))
    meta_comp = meta.get("component") if isinstance(meta.get("component"), Mapping) else {}
    comp_props = _cdx_props(meta_comp.get("properties"))

    # Check completeness property even if adapt() is called directly without parse_payload().
    if any(v.lower() == "true" for v in meta_props.get("swinv:scan:incomplete", [])):
        raise ValueError("Incomplete CycloneDX scan rejected")

    # Find durable device_id without ever falling back to hostname or static swinv:host ref.
    prop_device_id = None
    for prop_map in (comp_props, meta_props):
        for key in ("riskability:device_id", "device_id", "swinv:host:machine_id", "host:machine_id", "machine_id"):
            vals = prop_map.get(key)
            if vals:
                cand = _clean_durable_id(vals[0])
                if cand:
                    prop_device_id = cand
                    break
        if prop_device_id:
            break

    meta_serial = None
    if str(meta_comp.get("type") or "").lower() == "device":
        meta_serial = _clean_durable_id(meta_comp.get("serialNumber"))
        if not meta_serial:
            bref = _clean_durable_id(meta_comp.get("bom-ref"))
            if bref and not bref.startswith("swinv:"):
                meta_serial = bref

    raw_did = _mapped_or(row, mapping, "device_id", "device_id") or prop_device_id or meta_serial
    device_id = _clean_durable_id(raw_did)
    if not device_id:
        raise ValueError("CycloneDX document lacks a durable device_id and none was supplied in mapping")

    machine_id = _clean_durable_id(
        (comp_props.get("swinv:host:machine_id") or meta_props.get("machine_id") or [None])[0]
    )
    hostname = _clean_hostname(
        _mapped_or(row, mapping, "hostname", "hostname")
        or (comp_props.get("swinv:host:hostname") or [None])[0]
        or (meta_comp.get("name") if str(meta_comp.get("type") or "").lower() == "device" else None)
    )
    observed_at = _normalize_observed_at(
        _mapped_or(row, mapping, "observed_at", "metadata.timestamp", "timestamp", "observed_at")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    os_id = _clean_str((comp_props.get("swinv:host:os_id") or [None])[0])
    os_ver = _clean_str((comp_props.get("swinv:host:os_version_id") or [None])[0])
    arch = _normalize_arch((comp_props.get("swinv:host:architecture") or [None])[0])

    # Pre-flattened single CycloneDX component dict.
    if not _is_cyclonedx_doc(row) and "components" not in row:
        comps = [row]
    else:
        comps = _cdx_flatten_components(row.get("components"))

    # Recover OS context from operating-system components (Syft/swinv convention).
    for comp in comps:
        if str(comp.get("type") or "").lower() == "operating-system":
            cprops = _cdx_props(comp.get("properties"))
            if not os_id:
                os_id = _clean_str((cprops.get("syft:distro:id") or [comp.get("name")])[0])
            if not os_ver:
                os_ver = _clean_str((cprops.get("syft:distro:versionID") or [comp.get("version")])[0])

    out: List[Dict[str, Any]] = []
    if str(meta_comp.get("type") or "").lower() == "device":
        asset = _base_record(
            "asset",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            machine_id=machine_id,
            os_id=os_id,
            os_version_id=os_ver,
            architecture=arch,
        )
        desc = _clean_str(meta_comp.get("description"))
        if desc:
            asset["os_pretty_name"] = desc
        out.append(_validate_canonical(asset))

    for comp in comps:
        ctype = str(comp.get("type") or "").lower()
        if ctype in ("operating-system", "device"):
            continue
        cprops = _cdx_props(comp.get("properties"))

        if ctype == "container":
            crec = _base_record(
                "container",
                device_id=device_id,
                hostname=hostname,
                observed_at=observed_at,
                record_id=_clean_str(comp.get("bom-ref")),
                operation=op,
            )
            if _clean_str(comp.get("name")):
                crec["container_name"] = _clean_str(comp.get("name"))
            if _clean_str(comp.get("purl")):
                crec["image_purl"] = _clean_str(comp.get("purl"))
            out.append(_validate_canonical(crec))
            continue

        rec = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=_clean_str(comp.get("bom-ref")),
            operation=op,
            machine_id=machine_id,
            os_id=os_id,
            os_version_id=os_ver,
            architecture=arch,
        )
        name = _clean_str(comp.get("name"))
        group = _clean_str(comp.get("group"))
        version = _clean_str(comp.get("version"))
        purl = _clean_str(comp.get("purl"))
        vendor = _clean_str(comp.get("publisher")) or _clean_str(
            comp.get("supplier", {}).get("name") if isinstance(comp.get("supplier"), Mapping) else None
        )
        cpes = _normalize_cpes(comp.get("cpe"))
        for extra_cpe in cprops.get("swinv:component:cpe", []) + cprops.get("syft:cpe23", []):
            if extra_cpe not in cpes:
                cpes.append(extra_cpe)

        locations: List[str] = []
        evidence = comp.get("evidence")
        if isinstance(evidence, Mapping) and isinstance(evidence.get("occurrences"), list):
            for occ in evidence["occurrences"]:
                if isinstance(occ, Mapping):
                    loc = _clean_str(occ.get("location"))
                    if loc and loc not in locations:
                        locations.append(loc)
        for pkey, pvals in cprops.items():
            if pkey == "swinv:location" or (pkey.startswith("syft:location:") and pkey.endswith(":path")):
                for loc in pvals:
                    if loc not in locations:
                        locations.append(loc)

        sw_type = (
            _clean_str((cprops.get("swinv:component:type") or cprops.get("syft:package:type") or [None])[0])
            or _ecosystem_from_purl(purl)
            or "binary"
        )
        root = _clean_str((cprops.get("swinv:component:root") or [None])[0])

        if name:
            rec["name"] = name
        if group:
            rec["namespace"] = group
        if version:
            rec["version"] = version
        if purl:
            rec["purl"] = purl
        if cpes:
            rec["cpes"] = cpes
        if vendor:
            rec["vendor"] = vendor
        if locations:
            rec["path"] = locations[0]
            if len(locations) > 1:
                rec["locations"] = locations
        if root:
            rec["root"] = root
        bref = _clean_str(comp.get("bom-ref"))
        if bref:
            rec["installation_id"] = bref
        rec["type"] = sw_type
        out.append(_validate_canonical(_apply_mapping_overrides(rec, row, mapping, skip_fields=("device_id", "hostname", "observed_at", "operation"))))

    # Optional CycloneDX vulnerabilities / VEX block -> separate external_finding records.
    vulns = row.get("vulnerabilities")
    if isinstance(vulns, list):
        for vuln in vulns:
            if not isinstance(vuln, Mapping):
                continue
            vid = _clean_str(vuln.get("id"))
            bref = _clean_str(vuln.get("bom-ref"))
            analysis = vuln.get("analysis") if isinstance(vuln.get("analysis"), Mapping) else {}
            state = _clean_str(analysis.get("state")) or "open"
            frec = _base_record(
                "external_finding",
                device_id=device_id,
                hostname=hostname,
                observed_at=observed_at,
                record_id=bref or vid,
                operation=op,
            )
            frec["scanner"] = "cyclonedx"
            if vid:
                frec["advisory_id"] = vid
            frec["finding_id"] = bref or vid
            frec["name"] = _clean_str(vuln.get("description")) or vid
            frec["status"] = state.lower()
            out.append(_validate_canonical(frec))

    if not out:
        raise ValueError("CycloneDX document produced no canonical records")
    return out


def _clean_spdx_party(val: Any) -> Optional[str]:
    s = _clean_str(val)
    if not s or s.lower() in _SPDX_NOASSERTION:
        return None
    for prefix in ("Organization:", "Person:", "Tool:"):
        if s.startswith(prefix):
            s = s[len(prefix):].strip()
    return s if s and s.lower() not in _SPDX_NOASSERTION else None


def _adapt_spdx(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    # Check annotations for explicit device_id=<id> or machine_id=<id> when not in mapping.
    ann_device_id = None
    annotations = row.get("annotations")
    if isinstance(annotations, list):
        for ann in annotations:
            if not isinstance(ann, Mapping):
                continue
            comment = _clean_str(ann.get("comment")) or ""
            m = re.search(r"\b(?:device_id|machine_id)=([^\s,;]+)", comment)
            if m:
                cand = _clean_durable_id(m.group(1))
                if cand:
                    ann_device_id = cand
                    break

    raw_did = _mapped_or(row, mapping, "device_id", "device_id", "machine_id") or ann_device_id
    device_id = _clean_durable_id(raw_did)
    if not device_id:
        raise ValueError("SPDX document lacks a durable device_id and none was supplied in mapping")

    hostname = _clean_hostname(_mapped_or(row, mapping, "hostname", "hostname"))
    observed_at = _normalize_observed_at(
        _mapped_or(row, mapping, "observed_at", "creationInfo.created", "timestamp", "observed_at")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    packages = row.get("packages") if isinstance(row.get("packages"), list) else ([row] if not _is_spdx_doc(row) else [])
    described = set(row.get("documentDescribes") or []) if isinstance(row.get("documentDescribes"), list) else set()

    out: List[Dict[str, Any]] = []
    for pkg in packages:
        if not isinstance(pkg, Mapping):
            continue
        spdx_id = _clean_str(pkg.get("SPDXID"))
        name = _clean_str(pkg.get("name"))
        ver_raw = _clean_str(pkg.get("versionInfo"))
        version = None if (ver_raw is None or ver_raw.lower() in _SPDX_NOASSERTION) else ver_raw
        vendor = _clean_spdx_party(pkg.get("supplier")) or _clean_spdx_party(pkg.get("originator"))

        purl: Optional[str] = None
        cpes: List[str] = []
        ext_refs = pkg.get("externalRefs")
        if isinstance(ext_refs, list):
            for ref in ext_refs:
                if not isinstance(ref, Mapping):
                    continue
                rtype = (_clean_str(ref.get("referenceType")) or "").lower()
                rloc = _clean_str(ref.get("referenceLocator"))
                if not rloc:
                    continue
                if rtype == "purl" and not purl:
                    purl = rloc
                elif rtype in ("cpe23type", "cpe22type") and rloc not in cpes:
                    cpes.append(rloc)

        # Skip synthetic root document container node if it carries no package metadata.
        if spdx_id and spdx_id in described and not version and not purl and not cpes:
            continue

        rec = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=spdx_id,
            operation=op,
        )
        if name:
            rec["name"] = name
        if version:
            rec["version"] = version
        if vendor:
            rec["vendor"] = vendor
        if purl:
            rec["purl"] = purl
        if cpes:
            rec["cpes"] = cpes
        if spdx_id:
            rec["installation_id"] = spdx_id
        rec["type"] = _ecosystem_from_purl(purl) or "binary"
        out.append(_validate_canonical(_apply_mapping_overrides(rec, row, mapping, skip_fields=("device_id", "hostname", "observed_at", "operation"))))

    if not out:
        raise ValueError("SPDX document produced no canonical software records")
    return out


def _adapt_cim_inventory(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    # Never infer device_id from CIM dest, dvc, dns, or ip.
    raw_did = _mapped_or(
        row,
        mapping,
        "device_id",
        "dvc_id",
        "dest_id",
        "asset_id",
        "device_id",
        "object_id",
        "All_Inventory.dvc_id",
        "All_Inventory.dest_id",
        "All_Inventory.asset_id",
    )
    device_id = _clean_durable_id(raw_did)
    host_cand = _mapped_or(
        row,
        mapping,
        "hostname",
        "dest_nt_host",
        "dest_dns",
        "nt_host",
        "dns",
        "dest",
        "dvc",
        "All_Inventory.dest",
        "All_Inventory.dvc",
    )
    host_str = _clean_hostname(host_cand)
    hostname = None if (host_str and _is_ip_literal(host_str)) else host_str
    observed_at = _normalize_observed_at(
        _mapped_or(row, mapping, "observed_at", "_time", "timestamp", "observed_at")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    os_raw = _mapped_or(row, mapping, "os_id", "os", "All_Inventory.OS.os", "OS.os", "os_id")
    os_id, derived_ver = _normalize_os_id(os_raw)
    os_ver = _clean_str(
        _mapped_or(row, mapping, "os_version_id", "os_release", "All_Inventory.OS.os_release", "OS.os_release", "os_version_id")
    ) or derived_ver
    arch = _normalize_arch(
        _mapped_or(row, mapping, "architecture", "cpu_architecture", "All_Inventory.CPU.cpu_architecture", "architecture")
    )

    # Software sub-object.
    sw_name = _clean_str(
        _mapped_or(row, mapping, "name", "Installed_Software.name", "All_Inventory.Installed_Software.name", "software", "package", "product")
    )
    sw_ver = _clean_str(
        _mapped_or(row, mapping, "version", "Installed_Software.version", "All_Inventory.Installed_Software.version", "software_version", "package_version", "version")
    )
    if sw_name or sw_ver:
        rec = _base_record(
            "software",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_ver,
            architecture=arch,
        )
        if sw_name:
            rec["name"] = sw_name
        if sw_ver:
            rec["version"] = sw_ver
        vendor = _clean_str(
            _mapped_or(row, mapping, "vendor", "Installed_Software.vendor", "vendor", "publisher")
        )
        if vendor:
            rec["vendor"] = vendor
        path = _clean_str(_mapped_or(row, mapping, "path", "file_path", "path"))
        if path:
            rec["path"] = path
        purl = _clean_str(_mapped_or(row, mapping, "purl", "purl"))
        if purl:
            rec["purl"] = purl
        rec["type"] = _clean_str(_mapped_or(row, mapping, "type", "type")) or _ecosystem_from_purl(purl) or "binary"
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Updates / patches sub-object.
    patch_name = _clean_str(
        _first_present(row, "Installed_Updates.name", "All_Inventory.Installed_Updates.name", "update", "patch_id", "kb")
    )
    if patch_name:
        rec = _base_record(
            "patch",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            os_id=os_id,
            os_version_id=os_ver,
            architecture=arch,
        )
        rec["patch_id"] = patch_name
        rec["status"] = (_clean_str(_first_present(row, "status")) or "installed").lower()
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    # Asset plus optional network address.
    asset = _base_record(
        "asset",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        operation=op,
        os_id=os_id,
        os_version_id=os_ver,
        architecture=arch,
    )
    if os_raw:
        asset["os_pretty_name"] = _clean_str(os_raw)
    serial = _clean_durable_id(_first_present(row, "serial_number", "All_Inventory.serial_number"))
    if serial:
        asset["product_serial"] = serial
    puuid = _clean_durable_id(_first_present(row, "uuid", "All_Inventory.uuid"))
    if puuid:
        asset["product_uuid"] = puuid
    out = [_validate_canonical(_apply_mapping_overrides(asset, row, mapping))]

    ip_val = _clean_str(_first_present(row, "ip", "dest_ip", "Network.ip", "All_Inventory.Network.ip"))
    if ip_val and _is_ip_literal(ip_val):
        addr = _base_record("address", device_id=device_id, hostname=hostname, observed_at=observed_at, operation=op)
        addr["address"] = ip_val
        mac = _clean_str(_first_present(row, "mac", "Network.mac", "All_Inventory.Network.mac"))
        if mac:
            addr["mac"] = mac
        iface = _clean_str(_first_present(row, "interface", "Network.interface"))
        if iface:
            addr["interface"] = iface
        out.append(_validate_canonical(addr))
    return out


def _adapt_cim_ports(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    state = (_clean_str(_first_present(row, "state", "status", "Ports.state", "Ports.status")) or "").lower()
    if state in _NON_LISTENING_STATES:
        raise ValueError(f"CIM Endpoint.Ports row is not a listening socket (state={state!r})")

    raw_did = _mapped_or(
        row,
        mapping,
        "device_id",
        "dvc_id",
        "dest_id",
        "asset_id",
        "device_id",
        "Ports.dvc_id",
        "Ports.dest_id",
    )
    device_id = _clean_durable_id(raw_did)
    host_cand = _clean_hostname(
        _mapped_or(row, mapping, "hostname", "dest_nt_host", "dest_dns", "dest", "dvc", "Ports.dest", "Ports.dvc")
    )
    hostname = None if (host_cand and _is_ip_literal(host_cand)) else host_cand
    observed_at = _normalize_observed_at(_mapped_or(row, mapping, "observed_at", "_time", "timestamp", "observed_at"))
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    rec = _base_record(
        "listener",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        record_id=_clean_str(_mapped_or(row, mapping, "record_id", "record_id")),
        operation=op,
    )
    rec["port"] = _normalize_port(_mapped_or(row, mapping, "port", "dest_port", "port", "Ports.dest_port", "Ports.port"))
    proto = _normalize_protocol(_mapped_or(row, mapping, "protocol", "transport", "protocol", "Ports.transport", "Ports.protocol"))
    if proto:
        rec["protocol"] = proto
    addr = _clean_str(_mapped_or(row, mapping, "address", "dest_ip", "address", "Ports.dest_ip", "Ports.address"))
    if addr:
        rec["address"] = addr
    exe = _clean_str(
        _mapped_or(row, mapping, "executable", "process_path", "process_exec", "process", "Ports.process_path", "Ports.process")
    )
    if exe:
        rec["executable"] = exe
    pid = _normalize_nonneg_int(_first_present(row, "process_id", "pid", "Ports.process_id"), "pid")
    if pid is not None:
        rec["pid"] = pid
    user = _clean_str(_first_present(row, "user", "Ports.user"))
    if user:
        rec["user"] = user
    # CIM Endpoint.Ports never verifies package ownership, so purl is not emitted.
    return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]


def _adapt_cim_network(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    raw_did = _mapped_or(row, mapping, "device_id", "device_id", "dvc_id", "All_Traffic.dvc_id")
    device_id = _clean_durable_id(raw_did)
    observed_at = _normalize_observed_at(
        _mapped_or(row, mapping, "observed_at", "_time", "edge_last_seen", "timestamp", "observed_at")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    rec = _base_record(
        "flow",
        device_id=device_id,
        observed_at=observed_at,
        record_id=_clean_str(_mapped_or(row, mapping, "record_id", "record_id")),
        operation=op,
    )
    rec["src_ip"] = _clean_str(_mapped_or(row, mapping, "src_ip", "src_ip", "src", "All_Traffic.src_ip", "All_Traffic.src"))
    rec["dest_ip"] = _clean_str(_mapped_or(row, mapping, "dest_ip", "dest_ip", "dest", "All_Traffic.dest_ip", "All_Traffic.dest"))
    rec["port"] = _normalize_port(
        _mapped_or(row, mapping, "port", "dest_port", "port", "All_Traffic.dest_port", "All_Traffic.port"),
        allow_zero=True,
    )
    rec["protocol"] = _normalize_protocol(
        _mapped_or(row, mapping, "protocol", "transport", "protocol", "All_Traffic.transport", "All_Traffic.protocol")
    )
    action = _clean_str(_mapped_or(row, mapping, "action", "action", "All_Traffic.action"))
    if action:
        rec["action"] = action.lower()
    sessions = _mapped_or(row, mapping, "sessions", "sessions", "count", "All_Traffic.sessions")
    if sessions is not None:
        rec["sessions"] = _normalize_nonneg_int(sessions, "sessions")
    src_port = _first_present(row, "src_port", "All_Traffic.src_port")
    if src_port is not None:
        rec["src_port"] = _normalize_port(src_port, allow_zero=True)
    dvc = _clean_str(_first_present(row, "dvc", "All_Traffic.dvc"))
    if dvc:
        rec["dvc"] = dvc
    return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]


def _adapt_cim_vulnerabilities(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    raw_did = _mapped_or(
        row,
        mapping,
        "device_id",
        "dvc_id",
        "dest_id",
        "asset_id",
        "device_id",
        "Vulnerabilities.dvc_id",
        "Vulnerabilities.dest_id",
    )
    device_id = _clean_durable_id(raw_did)
    host_cand = _clean_hostname(
        _mapped_or(row, mapping, "hostname", "dest_nt_host", "dest_dns", "dest", "Vulnerabilities.dest")
    )
    hostname = None if (host_cand and _is_ip_literal(host_cand)) else host_cand
    observed_at = _normalize_observed_at(_mapped_or(row, mapping, "observed_at", "_time", "timestamp", "observed_at"))
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation"))

    finding_id = _clean_str(
        _mapped_or(row, mapping, "finding_id", "finding_id", "signature_id", "Vulnerabilities.signature_id")
    )
    name = _clean_str(
        _mapped_or(row, mapping, "name", "signature", "name", "Vulnerabilities.signature")
    )
    status = (_clean_str(_mapped_or(row, mapping, "status", "status", "Vulnerabilities.status")) or "open").lower()
    sev = _clean_str(_first_present(row, "severity", "Vulnerabilities.severity"))
    cvss = _first_present(row, "cvss", "Vulnerabilities.cvss")
    scanner = _clean_str(_first_present(row, "vendor_product", "Vulnerabilities.vendor_product")) or "cim_vulnerabilities"
    port_raw = _first_present(row, "dest_port", "port", "Vulnerabilities.dest_port")
    proto_raw = _first_present(row, "transport", "protocol", "Vulnerabilities.transport")

    cves = _extract_cves(_mapped_or(row, mapping, "advisory_id", "cve", "Vulnerabilities.cve"))
    targets = cves if cves else [None]

    out: List[Dict[str, Any]] = []
    for cve in targets:
        rec = _base_record(
            "external_finding",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=_clean_str(_mapped_or(row, mapping, "record_id", "record_id")) or finding_id,
            operation=op,
        )
        rec["scanner"] = scanner
        if cve:
            rec["advisory_id"] = cve
        if finding_id:
            rec["finding_id"] = finding_id
        if name:
            rec["name"] = name
        rec["status"] = status
        if sev:
            rec["severity"] = sev.lower()
        if cvss is not None and not isinstance(cvss, bool):
            rec["cvss"] = cvss
        if port_raw is not None:
            p = _normalize_port(port_raw, allow_zero=True)
            if p and p > 0:
                rec["port"] = p
        if proto_raw:
            rec["protocol"] = _normalize_protocol(proto_raw)
        out.append(_validate_canonical(_apply_mapping_overrides(rec, row, mapping, skip_fields=("advisory_id",))))
    return out


def _adapt_swinv_report(doc: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    scan = doc.get("scan") if isinstance(doc.get("scan"), Mapping) else {}
    if _as_bool_strict(scan.get("incomplete")) is True:
        raise ValueError("Incomplete swinv scan report rejected")

    host = doc.get("host") if isinstance(doc.get("host"), Mapping) else {}
    raw_did = _mapped_or(doc, mapping, "device_id", "host.machine_id", "device_id")
    device_id = _clean_durable_id(raw_did)
    machine_id = _clean_durable_id(host.get("machine_id"))
    hostname = _clean_hostname(_mapped_or(doc, mapping, "hostname", "host.hostname"))
    observed_at = _normalize_observed_at(
        _mapped_or(doc, mapping, "observed_at", "scan.started_at", "scan.finished_at")
    )
    os_id = _clean_str(host.get("os_id"))
    os_ver = _clean_str(host.get("os_version_id"))
    arch = _normalize_arch(host.get("architecture"))

    asset = _base_record(
        "asset",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        machine_id=machine_id,
        os_id=os_id,
        os_version_id=os_ver,
        architecture=arch,
    )
    for hkey in (
        "fqdn",
        "boot_id",
        "os_pretty_name",
        "kernel_release",
        "virtualization",
        "system_vendor",
        "product_name",
    ):
        val = _clean_str(host.get(hkey))
        if val:
            asset[hkey] = val
    for id_key in ("product_serial", "product_uuid"):
        val = _clean_durable_id(host.get(id_key))
        if val:
            asset[id_key] = val

    out: List[Dict[str, Any]] = [_validate_canonical(asset)]

    # Addresses from host.interfaces or host.ipv4 / host.ipv6.
    emitted_ips = set()
    if isinstance(host.get("interfaces"), list):
        for iface in host["interfaces"]:
            if not isinstance(iface, Mapping):
                continue
            iname = _clean_str(iface.get("name"))
            mac = _clean_str(iface.get("mac"))
            itype = _clean_str(iface.get("type"))
            istate = _clean_str(iface.get("state"))
            for addr_str in _normalize_str_list(iface.get("addresses")):
                ip_norm, _, _ = _normalize_ip(addr_str)
                key = (ip_norm, iname)
                if key in emitted_ips:
                    continue
                emitted_ips.add(key)
                arec = _base_record("address", device_id=device_id, hostname=hostname, observed_at=observed_at)
                arec["address"] = addr_str
                if iname:
                    arec["interface"] = iname
                if mac:
                    arec["mac"] = mac
                if itype:
                    arec["interface_type"] = itype
                if istate:
                    arec["state"] = istate
                out.append(_validate_canonical(arec))
    for ip_list_key in ("ipv4", "ipv6"):
        for ip_val in _normalize_str_list(host.get(ip_list_key)):
            if _is_ip_literal(ip_val) and (ip_val, None) not in emitted_ips:
                arec = _base_record("address", device_id=device_id, hostname=hostname, observed_at=observed_at)
                arec["address"] = ip_val
                out.append(_validate_canonical(arec))

    # Components.
    for comp in doc.get("components") or []:
        if not isinstance(comp, Mapping):
            continue
        merged = dict(comp)
        merged.setdefault("machine_id", machine_id or device_id)
        if hostname:
            merged.setdefault("hostname", hostname)
        if observed_at is not None:
            merged.setdefault("scanned_at", observed_at)
        if os_id:
            merged.setdefault("os_id", os_id)
        if os_ver:
            merged.setdefault("os_version_id", os_ver)
        if arch:
            merged.setdefault("architecture", arch)
        out.extend(_adapt_swinv_line(merged, {"device_id": f"={device_id}"}))

    # Exposure listeners.
    for exp in doc.get("exposure") or []:
        if not isinstance(exp, Mapping):
            continue
        conf = _clean_str(exp.get("confidence"))
        comps = _normalize_str_list(exp.get("components"))
        verified_purls = [
            p for p in comps if _listener_purl_if_verified(p, confidence=conf) is not None
        ]
        targets = verified_purls if verified_purls else [None]
        for vpurl in targets:
            row_exp = dict(exp)
            row_exp["record_type"] = "exposure"
            if vpurl:
                row_exp["purl"] = vpurl
            else:
                row_exp.pop("purl", None)
            if hostname:
                row_exp.setdefault("hostname", hostname)
            if observed_at is not None:
                row_exp.setdefault("scanned_at", observed_at)
            out.extend(_adapt_swinv_line(row_exp, {"device_id": f"={device_id}"}))

    # Containers.
    for cont in doc.get("containers") or []:
        if not isinstance(cont, Mapping):
            continue
        row_cont = dict(cont)
        row_cont["record_type"] = "container"
        if hostname:
            row_cont.setdefault("hostname", hostname)
        if observed_at is not None:
            row_cont.setdefault("scanned_at", observed_at)
        out.extend(_adapt_swinv_line(row_cont, {"device_id": f"={device_id}"}))

    return out


def _adapt_swinv_line(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    rtype = (_clean_str(row.get("record_type")) or "").lower()
    raw_did = _mapped_or(row, mapping, "device_id", "machine_id", "device_id")
    device_id = _clean_durable_id(raw_did)
    machine_id = _clean_durable_id(_first_present(row, "machine_id"))
    hostname = _clean_hostname(_mapped_or(row, mapping, "hostname", "hostname"))
    observed_at = _normalize_observed_at(
        _mapped_or(row, mapping, "observed_at", "scanned_at", "timestamp", "observed_at")
    )
    op = _normalize_operation(_mapped_or(row, mapping, "operation", "operation", "change"))
    os_id = _clean_str(_mapped_or(row, mapping, "os_id", "os_id"))
    os_ver = _clean_str(_mapped_or(row, mapping, "os_version_id", "os_version_id"))
    arch = _normalize_arch(_mapped_or(row, mapping, "architecture", "architecture"))

    if rtype == "heartbeat":
        rec = _base_record(
            "heartbeat",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            record_id=_clean_str(_first_present(row, "scan_id")),
            operation=op,
            machine_id=machine_id,
            os_id=os_id,
            os_version_id=os_ver,
            architecture=arch,
        )
        for key in (
            "digest",
            "n_components",
            "os_build",
            "os_display_version",
            "os_edition",
            "os_installation_type",
            "schema_version",
            "scan_id",
            "swinv_version",
            "counts",
            "sources",
            "scan_profile",
            "duration_ms",
            "inventory_components",
        ):
            if key in row and row[key] is not None:
                rec[key] = row[key]
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    if rtype == "exposure":
        rec = _base_record(
            "listener",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            machine_id=machine_id,
        )
        rec["port"] = _normalize_port(_first_present(row, "port"))
        proto = _normalize_protocol(_first_present(row, "protocol"))
        if proto:
            rec["protocol"] = proto
        addr = _clean_str(_first_present(row, "address"))
        if addr:
            rec["address"] = addr
        bscope = _clean_str(_first_present(row, "bind_scope"))
        if bscope:
            rec["bind_scope"] = bscope
        exe = _clean_str(_first_present(row, "executable"))
        if exe:
            rec["executable"] = exe
        conf = _clean_str(_first_present(row, "confidence"))
        if conf:
            rec["confidence"] = conf.lower()
        # Preserve purl only when ownership is verified (confidence == high or explicit flag).
        vpurl = _listener_purl_if_verified(
            row.get("purl"),
            verified_flag=row.get("ownership_verified"),
            confidence=conf,
        )
        if vpurl:
            rec["purl"] = vpurl
        for key in ("family", "unit", "user", "pid", "processes", "os_component", "root", "container_id", "container_name"):
            if key in row and row[key] is not None:
                rec[key] = row[key]
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    if rtype == "container":
        rec = _base_record(
            "container",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            machine_id=machine_id,
            os_id=os_id,
            os_version_id=os_ver,
        )
        for key in ("container_id", "container_name", "runtime", "state", "image_ref", "image_digest", "image_purl"):
            val = _clean_str(row.get(key))
            if val:
                rec[key] = val
        decl_ep = _normalize_str_list(row.get("declared_endpoints"), split_semicolon=True)
        if decl_ep:
            rec["declared_endpoints"] = decl_ep
        eps = _normalize_str_list(row.get("endpoints"), split_semicolon=True)
        if eps:
            rec["endpoints"] = eps
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    if rtype == "link":
        rec = _base_record(
            "library",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            machine_id=machine_id,
        )
        for key in ("executable", "soname", "path", "purl", "root", "os_component", "n_symbols", "listening"):
            if key in row and row[key] is not None:
                rec[key] = row[key]
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    if rtype == "config":
        rec = _base_record(
            "config",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            machine_id=machine_id,
        )
        cfg_kind = _clean_str(row.get("kind"))
        if cfg_kind:
            rec["config_kind"] = cfg_kind
        for key in ("name", "path", "command", "executable", "attack", "n_evidence", "root"):
            if key in row and row[key] is not None:
                rec[key] = row[key]
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    if rtype == "address":
        rec = _base_record(
            "address",
            device_id=device_id,
            hostname=hostname,
            observed_at=observed_at,
            operation=op,
            machine_id=machine_id,
        )
        for key in ("address", "family", "interface", "mac", "prefix_length", "scope", "interface_type", "state"):
            if key in row and row[key] is not None:
                rec[key] = row[key]
        return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]

    if rtype and rtype != "component":
        raise ValueError(f"Unsupported swinv record_type {rtype!r}")

    # Default swinv line (no record_type) or CSV row -> software component.
    rec = _base_record(
        "software",
        device_id=device_id,
        hostname=hostname,
        observed_at=observed_at,
        operation=op,
        machine_id=machine_id,
        os_id=os_id,
        os_version_id=os_ver,
        architecture=arch,
    )
    name = _clean_str(row.get("name"))
    ver = _clean_str(row.get("version"))
    sw_type = _clean_str(row.get("type"))
    purl = _clean_str(row.get("purl"))
    cpes = _normalize_cpes(row.get("cpes"))
    primary_path, locations = _normalize_paths(row.get("path") or row.get("locations"))
    vendor = _clean_str(row.get("vendor"))
    root = _clean_str(row.get("root"))
    inst_id = _clean_str(row.get("installation_id"))

    if name:
        rec["name"] = name
    if ver:
        rec["version"] = ver
    rec["type"] = sw_type or _ecosystem_from_purl(purl) or "binary"
    if purl:
        rec["purl"] = purl
    if cpes:
        rec["cpes"] = cpes
    if primary_path:
        rec["path"] = primary_path
    if locations:
        rec["locations"] = locations
    if vendor:
        rec["vendor"] = vendor
    if root:
        rec["root"] = root
    if inst_id:
        rec["installation_id"] = inst_id

    for extra in ("source_package", "namespace", "language", "found_by", "sha256", "owned_by", "attributes"):
        val = row.get(extra)
        if val is not None and not (isinstance(val, str) and not val.strip()):
            rec[extra] = val
    licenses = _normalize_str_list(row.get("licenses"), split_semicolon=True)
    if licenses:
        rec["licenses"] = licenses

    return [_validate_canonical(_apply_mapping_overrides(rec, row, mapping))]


def _adapt_swinv(row: Dict[str, Any], mapping: Dict[str, str]) -> List[Dict[str, Any]]:
    if _is_swinv_report_doc(row):
        return _adapt_swinv_report(row, mapping)
    return _adapt_swinv_line(row, mapping)


_ADAPTERS = {
    "generic": _adapt_generic,
    "defender": _adapt_defender,
    "intune": _adapt_intune,
    "sccm": _adapt_sccm,
    "crowdstrike": _adapt_crowdstrike,
    "tanium": _adapt_tanium,
    "servicenow": _adapt_servicenow,
    "tenable": _adapt_tenable,
    "qualys": _adapt_qualys,
    "osquery": _adapt_osquery,
    "cyclonedx": _adapt_cyclonedx,
    "spdx": _adapt_spdx,
    "cim_inventory": _adapt_cim_inventory,
    "cim_ports": _adapt_cim_ports,
    "cim_network": _adapt_cim_network,
    "cim_vulnerabilities": _adapt_cim_vulnerabilities,
    "swinv": _adapt_swinv,
}


def adapt(
    profile: str,
    row: dict,
    mapping: Optional[Mapping[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Adapt a raw parsed row into one or more canonical Riskability records.

    Raises ``ValueError`` on unknown profile, invalid row or mapping, missing
    durable ``device_id`` (for any kind other than ``flow``), or invalid field
    values.
    """
    if not isinstance(profile, str) or not profile.strip():
        raise ValueError("Profile must be a non-empty string")
    key = profile.strip().lower()
    adapter = _ADAPTERS.get(key)
    if adapter is None:
        raise ValueError(f"Unknown source profile {profile!r}")

    if not isinstance(row, dict) or not row:
        raise ValueError("Row must be a non-empty dict")

    clean_mapping = _validate_mapping(mapping)
    return adapter(row, clean_mapping)
