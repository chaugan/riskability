"""Versioned evidence and deterministic reconciliation, independent of Splunk."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime

from . import source_adapters as adapters
from . import match, purl

MAX_BYTES = 16 * 1024 * 1024
MAX_RECORDS = 100000
SCHEMA = 1
POLLING = ("index", "api", "directory")
DELIVERY = ("push", "directory")
SLUG = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}"
KINDS = {
    "asset": (),
    "software": ("type", "name", "root", "path", "installation_id"),
    "address": ("address",),
    "listener": ("address", "protocol", "port", "purl", "container_id"),
    "container": ("container_id",),
    "library": ("executable", "path", "purl", "container_id"),
    "config": ("config_kind", "name", "path", "executable"),
    "patch": ("patch_id", "name", "kb", "version"),
    "heartbeat": (),
    "flow": ("src_ip", "dest_ip", "protocol", "port", "observed_at"),
    "external_finding": (
        "finding_id",
        "advisory_id",
        "name",
        "path",
        "port",
        "protocol",
    ),
}
# The public snapshot is a projection. Never copy arbitrary event fields or _raw.
PUBLIC = """hostname asset_id source_id scope_id_native schema_version observed_at source_ref
device_id display_name machine_id os_id os_version_id architecture vendor name version type
purl path root installation_id cpe_list address protocol port bind_scope executable unit
container_id container_name confidence user os_component runtime state image_ref image_digest
endpoints_text declared_endpoints_text executable_purl soname config_kind attack schedule mode
setuid setgid world_writable n_evidence kb servicing_stream src_ip dest_ip sessions
advisory_id finding_id status record_id source_package ecosystem provenance coverage
source_priority authority_reason stale_after valid_from valid_to patch_id scanner severity cvss product_name product_version first_seen last_seen""".split()


def packed(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def digest(*values):
    return hashlib.sha256(packed(values).encode()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def string(value, label, size=512):
    require(
        isinstance(value, (str, int)) and not isinstance(value, bool),
        "Invalid " + label,
    )
    value = str(value).strip()
    require(
        0 < len(value) <= size and not re.search(r"[\x00-\x1f\x7f]", value),
        "Invalid " + label,
    )
    return value


def number(value, minimum, maximum, name):
    require(
        re.fullmatch(r"[0-9]{1,14}", str(value)) and minimum <= int(value) <= maximum,
        f"{name} must be between {minimum} and {maximum}",
    )
    return int(value)


def epoch(value, now):
    try:
        if isinstance(value, str) and not re.fullmatch(r"\d+(?:\.\d+)?", value):
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            require(parsed.tzinfo is not None, "A timezone is required")
            value = parsed.timestamp()
        value = float(value)
        if value > 1e12:
            value /= 1000
        require(0 < value <= now + 300, "Timestamp out of range")
        return value
    except (ValueError, TypeError, OverflowError):
        raise ValueError(
            "Use a valid UTC observation time no more than five minutes ahead"
        ) from None


def configuration(raw):
    require(isinstance(raw, dict), "Provide a source configuration")
    cfg = {}
    for key in ("source_id", "scope", "profile", "transport"):
        v = string(raw.get(key), key)
        require(re.fullmatch(SLUG, v), "Invalid " + key)
        cfg[key] = v
    require(cfg["source_id"].lower() != "native-swinv", "Reserved source name")
    require(cfg["profile"] in adapters.PROFILES, "Unknown adapter")
    cfg["label"] = string(raw.get("label") or cfg["source_id"], "label", 150)
    cfg["priority"] = number(raw.get("priority", 50), 1, 100, "Priority")
    cfg["stale_hours"] = number(raw.get("stale_hours", 168), 1, 8760, "Staleness")
    transport = cfg["transport"]
    require(transport in (*POLLING, "file", "push"), "Unknown transport")
    if transport in POLLING:
        minutes = number(
            raw.get("interval_minutes", 60), 5, 10080, "Interval in minutes"
        )
        require(minutes % 5 == 0, "Use a multiple of five minutes")
        cfg["interval_minutes"] = minutes
    if transport in (*DELIVERY, "api"):
        cfg["max_removal_percent"] = number(
            raw.get("max_removal_percent", 20), 0, 100, "Snapshot removal limit"
        )
    if transport == "api":
        from .source_vendor import validate_api

        cfg["url"] = string(raw.get("url"), "API URL", 4096)
        for key in (
            "username",
            "token_url",
            "scope_oauth",
            "records_path",
            "cursor_field",
            "cursor_param",
            "offset_param",
            "page_param",
        ):
            if raw.get(key):
                cfg[key] = string(raw[key], key, 2048)
        cfg["auth_type"] = string(raw.get("auth_type") or "none", "authentication")
        cfg["pagination"] = string(raw.get("pagination") or "auto", "pagination")
        cfg["page_size"] = number(raw.get("page_size") or 500, 1, 10000, "Page size")
        cfg["snapshot"] = raw.get("snapshot", False)
        require(isinstance(cfg["snapshot"], bool), "Invalid snapshot setting")
        require(
            not raw.get("api_headers"),
            "Use named authentication instead of custom headers",
        )
        validate_api(cfg)
    cfg["lookback_days"] = number(raw.get("lookback_days") or 30, 1, 365, "Lookback")
    if cfg["transport"] == "index":
        for field in ("index", "sourcetype"):
            value = string(raw.get(field), field)
            require(
                re.fullmatch(
                    SLUG if field == "index" else r"[a-zA-Z0-9][\w.:/-]{0,127}", value
                ),
                "Use a single literal " + field,
            )
            cfg[field] = value
        require(
            not cfg["index"].lower().startswith("riskability_"),
            "Do not ingest Riskability outputs",
        )
    for field in ("identities", "mapping"):
        obj = raw.get(field, {})
        require(isinstance(obj, dict), field + " must be a JSON object")
        cfg[field] = {string(k, field): string(v, field, 2048) for k, v in obj.items()}
    for target in cfg["identities"].values():
        require(
            re.fullmatch(r"(?:swinv:)?" + SLUG, target)
            and not target.startswith("swinv:rk-"),
            "Use an asset alias or swinv:hostname for supplemental evidence",
        )
    require(
        len(set(v.lower() for v in cfg["identities"].values()))
        == len(cfg["identities"]),
        "Two devices in one source cannot share an asset alias",
    )
    require(
        len(packed(cfg).encode()) < 2_000_000,
        "Split this identity map into smaller scopes",
    )
    return cfg


def identity(cfg, native):
    # The display label is mutable. Neither names nor addresses assign identity.
    alias = cfg["identities"].get(native)
    if alias and alias.startswith("swinv:"):
        return alias[6:]
    if alias and re.fullmatch(r"rk-.*-[a-f0-9]{12,20}", alias):
        return alias
    if alias:
        return "rk-" + alias.lower() + "-" + digest("alias", alias.lower())[:12]
    return (
        "rk-" + cfg["source_id"].lower() + "-" + digest(cfg["source_id"], native)[:20]
    )


def canonical(cfg, raw, at, now, batch_id):
    require(isinstance(raw, dict), "Expected an object")
    row = {key: raw[key] for key in PUBLIC if raw.get(key) not in (None, "")}
    kind = raw.get("kind")
    require(kind in KINDS, "Unknown evidence kind")
    native = string(
        raw.get("device_id") or ("network" if kind == "flow" else None), "device ID"
    )
    host = identity(cfg, native)
    when = epoch(raw.get("observed_at") or at, now)
    row.update(
        schema_version=SCHEMA,
        evidence_kind=kind,
        source_id=cfg["source_id"],
        device_id=native,
        hostname=host,
        asset_id=host,
        scope_id_native=cfg["scope"],
        observed_at=when,
        display_name=raw.get("hostname") or native,
        source_priority=cfg["priority"],
        stale_after=when + 3600 * cfg["stale_hours"],
        source_ref=batch_id,
        operation=raw.get("operation", "upsert"),
    )
    require(row["operation"] in ("upsert", "remove"), "Invalid operation")
    for key in ("endpoints", "declared_endpoints"):
        if isinstance(raw.get(key), list):
            row[key + "_text"] = ";".join(str(v) for v in raw[key])
    for key in ("attack", "user"):
        if isinstance(row.get(key), list):
            row[key] = " ".join(str(v) for v in row[key])
    for field, value in row.items():
        require(
            isinstance(value, (str, bool, int, float))
            and len(str(value)) <= 4096
            and not re.search(r"[\x00-\x1f\x7f]", str(value)),
            "Invalid field " + field,
        )
    removal = row["operation"] == "remove"
    if removal and row.get("record_id"):
        pass
    elif kind == "software":
        package = purl.parse(row.get("purl", ""))
        row["name"] = string(row.get("name") or package.get("name"), "software name")
        if not row.get("version") and package.get("version"):
            row["version"] = package["version"]
        row["type"] = str(row.get("type") or "binary").lower()
        row["version"] = str(row.get("version") or "")
        row["path"] = str(row.get("path") or "")
        row["root"] = str(row.get("root") or "")
        cpes = raw.get("cpes") or []
        if isinstance(cpes, str):
            cpes = cpes.split()
        require(isinstance(cpes, list) and len(cpes) <= 128, "Invalid CPE list")
        if cpes:
            row["cpe_list"] = " ".join(string(v, "CPE", 2048) for v in cpes)
        if not row["version"] or (
            row["type"] in ("binary", "generic", "unknown")
            and not match.cpe_candidate_keys(row)
        ):
            row["coverage"] = "missing version or package identity"
        require(
            not any(
                '"' in str(row.get(f, "")) for f in ("name", "version", "path", "root")
            ),
            "A double quote cannot be represented safely in the findings index",
        )
    elif kind in ("address", "listener", "flow"):
        for key in ("src_ip", "dest_ip") if kind == "flow" else ("address",):
            ip = ipaddress.ip_address(string(row.get(key), key))
            require(
                not ip.is_multicast and (kind == "listener" or not ip.is_unspecified),
                "Invalid endpoint",
            )
            row[key] = str(ip)
        if kind == "address":
            row["valid_from"] = epoch(row.get("valid_from") or when, now)
            row["valid_to"] = epoch(row.get("valid_to") or when, now)
            require(row["valid_from"] <= row["valid_to"], "Invalid address interval")
        else:
            row["port"] = number(row.get("port"), 1, 65535, "Port")
            row["protocol"] = str(row.get("protocol", "")).lower()
            require(row["protocol"] in ("tcp", "udp"), "Specify TCP or UDP")
            if kind == "listener":
                row["bind_scope"] = (
                    "wildcard"
                    if ip.is_unspecified
                    else "loopback"
                    if ip.is_loopback
                    else "specific"
                )
                if not row.get("purl"):
                    row["coverage"] = "listener ownership unknown"
            else:
                row["sessions"] = number(
                    row.get("sessions", 1), 1, 10**12, "Session count"
                )
                if str(raw.get("action", "")).lower() not in (
                    "allowed",
                    "allow",
                    "permit",
                    "permitted",
                    "accept",
                    "accepted",
                ):
                    row["coverage"] = "no explicit permit"
    elif kind == "external_finding":
        require(
            row.get("finding_id") or row.get("advisory_id"),
            "Missing scanner finding identity",
        )
    elif kind == "patch":
        row["kb"] = row.get("kb") or row.get("patch_id") or row.get("name")
        require(row["kb"], "Missing patch identity")
    elif kind in ("container", "library", "config"):
        require(any(row.get(k) for k in KINDS[kind]), "Missing " + kind + " identity")
    if removal and not row.get("record_id"):
        require(
            kind == "software" and row.get("name") and row.get("version"),
            "Removals need a stable record_id or an exact software installation and version",
        )
    if row.get("record_id"):
        rid = ["id", str(row["record_id"])]
        if kind == "external_finding":
            rid.extend([row.get("advisory_id"), row.get("port"), row.get("protocol")])
    else:
        rid = [row.get(k, "") for k in KINDS[kind]]
    row["uid"] = digest(cfg["source_id"], native, kind, rid)
    return row


def changes(cfg, batch, previous, stats, now, indexed=None):
    """Build a candidate revision in memory. An invalid row rejects the whole batch."""
    mode = batch.get("mode")
    require(mode in ("heartbeat", "snapshot", "delta"), "Unknown batch mode")
    seq = number(batch.get("sequence"), 1, 10**12, "Sequence")
    require(
        seq == int(stats.get("sequence", 0)) + 1,
        "Sequence gap or already processed batch",
    )
    bid = string(batch.get("batch_id"), "batch ID", 160)
    require(bid not in stats.get("recent_batches", []), "Batch ID already used")
    observed = epoch(batch.get("observed_at"), now)
    snapshot = mode == "snapshot"
    if cfg["transport"] == "index":
        require(
            mode == "delta" and indexed is not None,
            "Indexed feeds use incremental updates",
        )
        inputs = indexed
    elif cfg["transport"] == "api":
        require(
            indexed is not None
            and mode == ("snapshot" if cfg["snapshot"] else "delta"),
            "Invalid API import mode",
        )
        inputs = indexed
    elif mode == "heartbeat":
        require(not batch.get("data"), "A heartbeat must not carry changes")
        inputs = []
    else:
        data = batch.get("data")
        require(
            isinstance(data, str) and len(data.encode()) <= MAX_BYTES,
            "Invalid or oversized file",
        )
        inputs = adapters.parse_payload(data, batch.get("format", "auto"))
    require(len(inputs) <= MAX_RECORDS, "Too many rows, split sources by scope")
    if snapshot:
        require(
            inputs, "An empty snapshot cannot remove inventory. Use explicit removals"
        )
        require(
            observed >= now - 3600 * cfg["stale_hours"],
            "A stale snapshot cannot replace current records",
        )
        require(
            batch.get("complete") is True
            and number(batch.get("expected_count"), 0, MAX_RECORDS, "Expected rows")
            == len(inputs),
            "A full snapshot requires explicit completeness and an exact source row count",
        )
        require(
            observed > stats.get("last_data", 0),
            "Snapshot older than existing evidence",
        )
    incoming = {}
    emitted = 0
    for index, event in enumerate(inputs):
        try:
            rows = adapters.adapt(cfg["profile"], event, cfg["mapping"])
            require(rows, "No records for this input")
            for item in rows:
                emitted += 1
                require(emitted <= MAX_RECORDS, "Too many expanded records")
                if cfg["transport"] == "index" and not item.get("observed_at"):
                    item["observed_at"] = event.get("_time")
                row = canonical(cfg, item, observed, now, bid)
                key = row["uid"]
                require(
                    not snapshot or row["operation"] == "upsert",
                    "Snapshot contains a removal",
                )
                if key in incoming:
                    other = incoming[key]
                    if other == row:
                        continue
                    require(
                        not snapshot and other["observed_at"] != row["observed_at"],
                        "Conflicting records share an identity. Map a distinct record_id or installation_id",
                    )
                    if other["observed_at"] > row["observed_at"]:
                        continue
                incoming[key] = row
        except (ValueError, TypeError, KeyError) as exc:
            raise ValueError(f"Input row {index + 1} — {exc}") from None
    if snapshot and inputs:
        require(
            any(r["evidence_kind"] != "heartbeat" for r in incoming.values()),
            "Heartbeats cannot replace inventory",
        )
        if previous:
            require(
                all(
                    r["observed_at"] >= now - 3600 * cfg["stale_hours"]
                    for r in incoming.values()
                    if r["evidence_kind"] == "software"
                ),
                "Snapshot contains stale software",
            )
    state = {} if snapshot else dict(previous)
    # Flows are observations with an explicit horizon, not persistent software.
    state = {
        k: v
        for k, v in state.items()
        if v["evidence_kind"] != "flow" or v["stale_after"] >= now
    }
    if mode == "heartbeat":
        require(previous, "Send inventory before a heartbeat")
        # A source heartbeat is contact with the collector. Keep endpoints'
        # observation times and host contact separate.
    if snapshot:
        require(
            observed > max((r["observed_at"] for r in previous.values()), default=0),
            "A snapshot must be newer than the existing records",
        )
    for uid, row in incoming.items():
        old = previous.get(uid)
        if old and row["observed_at"] < old["observed_at"]:
            require(
                cfg["transport"] == "index",
                "Out-of-order updates cannot overwrite newer evidence",
            )
            state[uid] = old
            continue
        if (
            old
            and row["evidence_kind"] == "address"
            and row.get("address") == old.get("address")
        ):
            row["valid_from"] = old.get("valid_from", row["valid_from"])
            row["max_gap"] = max(
                old.get("max_gap", 0), row["observed_at"] - old["observed_at"]
            )
            if not row["max_gap"]:
                row.pop("max_gap")
        if old and row["observed_at"] == old["observed_at"] and not snapshot:
            require(
                dict(row, source_ref=old["source_ref"]) == old,
                "Conflicting events have the same timestamp",
            )
            continue
        if row["operation"] == "remove":
            require(
                old is not None or cfg["transport"] == "index", "Unknown removal ID"
            )
            if old and not row.get("record_id"):
                require(
                    old.get("version") == row.get("version"),
                    "Removal version differs from the current installation",
                )
            require(
                row["observed_at"] >= now - 3600 * cfg["stale_hours"], "Stale removal"
            )
        elif (
            old
            and old.get("operation") == "upsert"
            and row.get("coverage")
            and not old.get("coverage")
        ):
            raise ValueError(
                "An incomplete update cannot replace previously verified evidence"
            )
        state[uid] = row
    old_live = {k: v for k, v in previous.items() if v["operation"] == "upsert"}
    live = {k: v for k, v in state.items() if v["operation"] == "upsert"}
    removed = old_live.keys() - live.keys()
    if snapshot:
        # Keep a time barrier for later incremental reconciliation.
        for uid in removed:
            state[uid] = dict(
                old_live[uid], operation="remove", observed_at=observed, source_ref=bid
            )
        for uid in previous.keys() - state.keys():
            state[uid] = previous[uid]
    require(
        len(state) <= MAX_RECORDS * 2,
        "Source state limit reached. Split the scope before applying",
    )
    gaps = sum(bool(r.get("coverage")) for r in live.values())
    if snapshot and removed and cfg["transport"] != "file":
        limit = cfg["max_removal_percent"]
        # Apply the limit separately to software so that a large set of
        # unrelated events cannot hide the loss of the installation list.
        for kind in {old_live[k]["evidence_kind"] for k in removed}:
            lost = sum(old_live[k]["evidence_kind"] == kind for k in removed)
            total = sum(v["evidence_kind"] == kind for v in old_live.values())
            require(
                lost * 100 <= total * limit,
                f"Snapshot blocked. Removing {lost} of {total} {kind} records exceeds the {limit}% limit. Verify scope and completeness first",
            )
    if snapshot and removed:
        missing_kinds = {old_live[uid]["evidence_kind"] for uid in removed} - {
            r["evidence_kind"] for r in live.values()
        }
        require(
            "software" not in missing_kinds,
            "A snapshot without its software section cannot remove inventory. Use explicit removals",
        )
        require(
            not any(
                r.get("coverage") and r["evidence_kind"] == "software"
                for r in live.values()
            ),
            "Resolve software identity gaps before replacing a previous snapshot",
        )
    latest = max(
        (
            r["observed_at"]
            for r in incoming.values()
            if r["evidence_kind"] != "heartbeat"
        ),
        default=0,
    )
    info = dict(
        records=len(live),
        assets=len(
            {r["hostname"] for r in live.values() if r["evidence_kind"] != "flow"}
        ),
        software=sum(r["evidence_kind"] == "software" for r in live.values()),
        gaps=gaps,
        conflicts=0,
        last_contact=max(observed, stats.get("last_contact", 0)),
        last_success=now,
        last_data=max(latest, stats.get("last_data", 0), observed if snapshot else 0),
        sequence=seq,
        error="",
        recent_batches=(stats.get("recent_batches", []) + [bid])[-64:],
    )
    diff = dict(
        added=len(live.keys() - old_live.keys()),
        removed=len(removed),
        updated=sum(live[k] != old_live[k] for k in live.keys() & old_live.keys()),
    )
    return state, info, diff


def resolve(states, configs):
    """One provider for each asset and evidence type. Do not mix partial product sets."""
    groups = defaultdict(lambda: defaultdict(list))
    names = defaultdict(set)
    conflicts = defaultdict(int)
    for source, records in states.items():
        for row in records.values():
            if row["operation"] == "remove":
                continue
            host = row["hostname"]
            kind = row["evidence_kind"]
            groups[(host, kind)][source].append(row)
            if kind != "flow":
                names[row["display_name"].lower()].add(host)
    published = []
    for (host, kind), providers in sorted(groups.items()):
        winner = min(providers, key=lambda s: (-configs[s]["priority"], s))
        if len(providers) > 1:
            for provider in providers:
                conflicts[provider] += 1
        for row in providers[winner]:
            if len(names[row["display_name"].lower()]) > 1:
                conflicts[winner] += 1
            if row.get("coverage") and kind == "flow":
                continue
            if not host.startswith("rk-") and kind in (
                "asset",
                "software",
                "heartbeat",
            ):
                # The native inventory keeps existing finding and exception keys.
                conflicts[winner] += 1
                continue
            doc = {
                k: v
                for k, v in row.items()
                if k in PUBLIC or k in ("evidence_kind", "max_gap")
            }
            doc.update(
                authority_reason="Highest priority, then source ID",
                provenance=" ".join(sorted(providers)),
            )
            published.append(doc)
    assets = {r["hostname"]: r for r in published if r["evidence_kind"] == "asset"}
    unique = {}
    for row in published:
        if row["evidence_kind"] != "software":
            continue
        for key in ("os_id", "os_version_id", "architecture"):
            if key in assets.get(row["hostname"], {}):
                row[key] = assets[row["hostname"]][key]
        key = match.finding_key(match.prepare_component(row), "identity")
        if key in unique:
            raise ValueError(
                "Installations collide in the matcher. Add path or installation_id"
            )
        unique[key] = row
    # Final explicit removals must also be matchable, but blank components
    # must never appear in inventory or be confused with real software.
    for source, records in states.items():
        for row in sorted(records.values(), key=lambda r: -r["observed_at"]):
            host = row["hostname"]
            if (
                row["evidence_kind"] == "software"
                and host.startswith("rk-")
                and (host, "software") not in groups
            ):
                groups[(host, "software")][source].append(row)
                published.append(
                    dict(
                        hostname=host,
                        asset_id=host,
                        evidence_kind="empty",
                        source_id=source,
                        observed_at=row["observed_at"],
                        schema_version=SCHEMA,
                    )
                )
    # A heartbeat advances contact alone. Keep observation times and matching
    # inputs separate so unchanged fleet snapshots do not force rematching.
    by_host = defaultdict(list)
    for row in published:
        if row["hostname"].startswith("rk-") and row["evidence_kind"] != "flow":
            by_host[row["hostname"]].append(row)
    for host, rows in by_host.items():
        components = [r for r in rows if r["evidence_kind"] in ("software", "empty")]
        data = [r for r in rows if r["evidence_kind"] != "heartbeat"]
        software_time = max((r["observed_at"] for r in components), default=0)
        owner = components[0] if components else rows[0]
        recorded = max(r["observed_at"] for r in rows)
        until = software_time + 3600 * configs[owner["source_id"]]["stale_hours"]
        if any(r.get("coverage") for r in components):
            until = 0
        signature = digest(
            sorted(
                digest(
                    *(
                        r.get(k)
                        for k in (
                            "source_id",
                            "evidence_kind",
                            "name",
                            "version",
                            "path",
                            "vendor",
                            "type",
                            "os_id",
                            "os_version_id",
                            "cpe_list",
                            "root",
                            "purl",
                            "source_package",
                            "installation_id",
                            "container_id",
                            "state",
                            "image_ref",
                        )
                    )
                )
                for r in data
                if r["evidence_kind"] in ("software", "empty", "container")
            )
        )
        for row in components:
            row["input_digest"] = signature
        asset = assets.get(host, owner)
        published.append(
            dict(
                hostname=host,
                asset_id=host,
                evidence_kind="summary",
                source_id=owner["source_id"],
                provenance=" ".join(sorted({r["source_id"] for r in rows})),
                display_name=asset.get("display_name", host),
                machine_id=asset.get("machine_id", ""),
                os_id=asset.get("os_id", ""),
                os_version_id=asset.get("os_version_id", ""),
                architecture=asset.get("architecture", ""),
                schema_version=SCHEMA,
                input_digest=signature,
                observed_at=software_time or recorded,
                last_contact=recorded,
                stale_after=until,
                n_components=sum(r["evidence_kind"] == "software" for r in rows),
            )
        )
    return published, conflicts
