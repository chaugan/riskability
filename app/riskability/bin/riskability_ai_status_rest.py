#!/usr/bin/env python
"""The user-facing half of the AI pipeline: one bit + precomputed overview.

    GET /riskability/ai_status   ->  {"enabled": true|false, "overview": {...}}

This is the only AI endpoint a normal user can reach, on purpose. The AI
page in the main app asks it this one question to decide whether to exist
-- and when the answer is no, the page renders nothing at all, so an
instance where AI was never configured shows users exactly as much AI as
it configured, which is none. The capability is search, which every role
that can open the page holds.

The overview data rides on the same GET, read entirely from the KV Store:
- riskability_aistate (_key=overview): expansion summary row (computed_at,
  open_cves, sea_0..sea_4, findings, assets, run_id)
- riskability_aiverdicts: cached CVE verdicts (freshness checked against
  the same 7-day TTL expansion uses, plus cached prose/metadata/explanations)
- riskability_aicurrent: per-finding current scores and tiers written by
  expansion, collapsed here to the highest-scoring finding per CVE and
  merged with the cached verdict's metadata and reasoning.

No searches run on page load: the expansion search precomputes the summary
and current scores, and this handler serves them instantly.

Separate file from riskability_ai_rest.py: splunkd allows exactly ONE
class implementing PersistentServerConnectionApplication per script file.
"""

from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))

import splunklib.results as splunk_results  # noqa: E402

from splunklib import client  # noqa: E402

from splunk.persistconn.application import PersistentServerConnectionApplication  # noqa: E402

STATE_COLLECTION = "riskability_aistate"
VERDICTS_COLLECTION = "riskability_aiverdicts"
CURRENT_COLLECTION = "riskability_aicurrent"

# Must match the 7-day freshness policy enforced by the queue, analyzer,
# expansion and replay stages (604800 seconds).
VERDICT_TTL_SECONDS = 7 * 86400

VALID_TIERS = ("P0", "P1", "P2", "P3", "P4")
TIER_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}
NON_MODEL_SOURCES = frozenset({"", "T0", "FALLBACK", "DEFERRED", "SKIPPED"})


def _reply(status: int, payload: dict) -> dict:
    return {
        "status": status,
        "payload": json.dumps(payload),
        "headers": {"Content-Type": "application/json"},
    }


def _first(value):
    """KV store fields arrive as lists for multivalue; consumers want the value."""
    if isinstance(value, list):
        return value[0] if value else ""
    return value


def _as_int(value, default: int = 0) -> int:
    raw = _first(value)
    if raw in ("", None):
        return default
    try:
        return int(float(raw))
    except (TypeError, ValueError):
        return default


def _is_model_source(source) -> bool:
    return str(_first(source) or "").strip().upper() not in NON_MODEL_SOURCES


def _is_t0_source(source) -> bool:
    return str(_first(source) or "").strip().upper() == "T0"


def _is_expired(analysed_at: int, now: int) -> bool:
    """Matches expansion's predicate: isnull(rk_at) OR rk_at < now() - 604800."""
    return analysed_at <= 0 or analysed_at > now or analysed_at < (now - VERDICT_TTL_SECONDS)


def _pages(data, **query):
    offset = 0
    while True:
        page = list(data.query(limit=2000, skip=offset, sort="_key:1", **query))
        yield from page
        if len(page) < 2000:
            return
        offset += len(page)


def _can_explain(service) -> bool:
    """Whether the caller holds riskability_ai_explain.

    The page opens to every role once AI is on, but asking the model to write
    an explanation is an egress an administrator has to have granted, and
    the explain endpoint refuses everyone else with a 403. The page asks here
    first so it can say so on the button, instead of failing after the click.
    """
    try:
        body = service.get("/services/authentication/current-context",
                           output_mode="json").body.read()
        caps = json.loads(body)["entry"][0]["content"].get("capabilities") or []
        if "riskability_ai_explain" in caps:
            return True
        # Splunk Free has no access control: every visitor is "admin",
        # current-context lists NO capabilities at all, and splunkd lets every
        # request through. Read literally, that disabled the button on every
        # Free instance with a message about groups that do not exist there.
        # Only Free gets this reading, and only when the list is empty: on a
        # licensed instance the capability decides, exactly as before.
        if not caps:
            info = service.get("/services/server/info", output_mode="json").body.read()
            return str(json.loads(info)["entry"][0]["content"].get("isFree")).lower() in ("1", "true")
        return False
    except Exception:
        return True   # unknown: leave the button, the endpoint still decides


def _overview_from_kv(service, now: int | None = None) -> dict:
    """Everything the AI overview page draws, read entirely from KV Store.

    Three collections:
    - riskability_aistate: the summary row (_key=overview) written by the
      expansion search (computed_at, open_cves, findings, assets, cves,
      latest_at, sea_0..sea_4, run_id)
    - riskability_aiverdicts: the CVE verdict cache (freshness checked against
      VERDICT_TTL_SECONDS, model analysis timestamp, cached metadata/prose)
    - riskability_aicurrent: per-finding current scores and tiers written by
      expansion, collapsed to the highest-scoring finding per CVE and merged
      with cached verdict information.

    No searches. No index reads. This cannot be slow or flaky.
    """
    now_ts = int(time.time()) if now is None else int(now)
    out = {
        "generated_at": now_ts,
        "verdict_ttl_seconds": VERDICT_TTL_SECONDS,
        "computed_at": 0,
        "last_expansion_at": 0,
        "last_analysis_at": 0,
        "open_cves": 0,
        "valid_cves": 0,
        "expired_cves": 0,
        "pending_cves": 0,
        "analyzed_cves": 0,
        "p0": 0,
        "p1": 0,
        "tier_counts": {t: 0 for t in VALID_TIERS},
        "grounding_checked": 0,
        "grounding_flagged": 0,
        "grounding_reasons": {},
        "results": [],
    }

    has_explicit_open_cves = False

    # -- summary row (written by expansion) -------------------------------
    try:
        rows = list(service.kvstore[STATE_COLLECTION].data.query(
            **{"query": json.dumps({"_key": "overview"})}))
        if rows:
            row = rows[0]
            # sea_0..sea_4 are distinct OPEN CVEs per exploit-likelihood band
            # across the whole catalogue, counted by the expansion search
            # before it filters to CVEs that have a verdict.
            for key in ("findings", "p0", "p1", "assets", "cves", "latest_at",
                        "computed_at", "open_cves",
                        "sea_0", "sea_1", "sea_2", "sea_3", "sea_4"):
                if key == "open_cves" and key in row and _first(row.get(key)) not in ("", None):
                    has_explicit_open_cves = True
                out[key] = _as_int(row.get(key), 0)
            out["last_run_id"] = _first(row.get("run_id")) or ""
            out["last_expansion_at"] = out["computed_at"]
            if not has_explicit_open_cves:
                sea_sum = sum(out.get("sea_%d" % i, 0) for i in range(5))
                if sea_sum > 0:
                    out["open_cves"] = sea_sum
    except Exception:
        pass  # summary not written yet (first expansion hasn't completed)

    # -- verdicts cache (freshness + metadata + latest model analysis) ----
    verdicts_by_cve = {}
    valid_verdicts = {}
    expired_verdict_cves = set()
    last_model_analysis_at = 0

    try:
        raw_verdicts = _pages(service.kvstore[VERDICTS_COLLECTION].data,
            **{"query": json.dumps(
                {"priority_tier": {"$in": list(VALID_TIERS)}})})
        for v in raw_verdicts:
            cve_id = str(_first(v.get("cve_id")) or "").strip()
            if not cve_id:
                continue
            v_at = _as_int(v.get("analysed_at"), 0)
            prev = verdicts_by_cve.get(cve_id)
            if prev is None or v_at >= _as_int(prev.get("analysed_at"), 0):
                verdicts_by_cve[cve_id] = v

        for cve_id, v in verdicts_by_cve.items():
            v_at = _as_int(v.get("analysed_at"), 0)
            v_src = _first(v.get("analysis_source"))
            if _is_model_source(v_src) and v_at > last_model_analysis_at:
                last_model_analysis_at = v_at
            if _is_t0_source(v_src) or not _is_expired(v_at, now_ts):
                valid_verdicts[cve_id] = v
            else:
                expired_verdict_cves.add(cve_id)
    except Exception:
        verdicts_by_cve = {}
        valid_verdicts = {}
        expired_verdict_cves = set()

    out["last_analysis_at"] = last_model_analysis_at

    # -- current per-finding scores/tiers (written by expansion) ----------
    current_best = {}   # cve_id -> best finding row
    current_assets = {} # cve_id -> set of asset_ids
    current_counts = {} # cve_id -> finding count

    have_current = False
    try:
        # Keep one representative and the host set per CVE, never an entire
        # fleet-sized list of individual findings alongside the reduction.
        rows = _pages(service.kvstore[CURRENT_COLLECTION].data,
                      fields="cve_id,priority_tier,priority_score,asset_id,finding_key,package,analysed_at,analysis_source,exposure_zone")
        for item in rows:
            have_current = True
            cve_id = str(_first(item.get("cve_id")) or "").strip()
            tier = str(_first(item.get("priority_tier")) or "").strip()
            if not cve_id or tier not in TIER_RANK:
                continue
            src = _first(item.get("analysis_source"))
            item_at = _as_int(item.get("analysed_at"), 0)
            if not _is_t0_source(src) and _is_expired(item_at, now_ts):
                continue
            current_counts[cve_id] = current_counts.get(cve_id, 0) + 1
            asset_id = str(_first(item.get("asset_id")) or "").strip()
            if asset_id:
                current_assets.setdefault(cve_id, set()).add(asset_id)
            prev = current_best.get(cve_id)
            if prev is None or _finding_rank(item) < _finding_rank(prev):
                current_best[cve_id] = item

        current_available = True
    except Exception:
        current_available = have_current = False
        current_best.clear()
        current_assets.clear()
        current_counts.clear()

    # Decide active rows:
    # - When riskability_aicurrent has rows, it is the authority for current
    #   highest-scoring findings per CVE (merged with cached verdict details).
    # - When riskability_aicurrent exists and is empty after an expansion run
    #   that produced 0 prioritized CVEs (e.g., all verdicts expired or no open
    #   findings), show 0 active rows instead of reviving closed/stale cache.
    # - Otherwise (collection not yet defined, or expansion has not run yet),
    #   fall back to fresh (non-expired) verdicts from riskability_aiverdicts.
    use_current = have_current or (
        current_available
        and out["computed_at"] > 0
        and (out.get("cves", 0) == 0 or out.get("open_cves", 0) == 0)
    )

    results = []
    if use_current:
        for cve_id, cur in current_best.items():
            cached = valid_verdicts.get(cve_id) if not _is_t0_source(cur.get("analysis_source")) else None
            row = _merge_current_and_cache(
                cur, cached,
                finding_count=current_counts.get(cve_id, 1),
                asset_count=len(current_assets.get(cve_id, set())),
            )
            results.append(row)
    else:
        for cve_id, v in valid_verdicts.items():
            results.append(_row_from_verdict(v))

    results.sort(key=lambda r: (
        -_as_int(r.get("priority_score"), 0),
        TIER_RANK.get(str(r.get("priority_tier") or ""), 99),
        str(r.get("cve_id") or ""),
    ))

    tier_counts = {t: 0 for t in VALID_TIERS}
    for r in results:
        tier = str(r.get("priority_tier") or "")
        if tier in tier_counts:
            tier_counts[tier] += 1

    active_cves = {r["cve_id"] for r in results if r.get("cve_id")}
    out["results"] = results
    out["tier_counts"] = tier_counts
    out["p0"] = tier_counts["P0"]
    out["p1"] = tier_counts["P1"]
    out["valid_cves"] = len(active_cves)
    out["analyzed_cves"] = len(active_cves)
    out["expired_cves"] = len(expired_verdict_cves - active_cves)
    out["pending_cves"] = max(
        0, out["open_cves"] - out["valid_cves"] - out["expired_cves"]
    )

    # Answer grounding quality over valid (non-expired) verdicts.
    flagged = 0
    checked = 0
    reasons = {}
    for v in valid_verdicts.values():
        if "grounding" not in v:
            continue
        checked += 1
        marks = v.get("grounding") or []
        if isinstance(marks, str):
            marks = [marks]
        if not marks:
            continue
        flagged += 1
        for mark in marks:
            reasons[mark] = reasons.get(mark, 0) + 1
    out["grounding_checked"] = checked
    out["grounding_flagged"] = flagged
    out["grounding_reasons"] = reasons

    return out


def _finding_rank(row: dict) -> tuple:
    """Lower tuple wins: highest score, highest tier, then deterministic IDs."""
    return (
        -_as_int(row.get("priority_score"), 0),
        TIER_RANK.get(str(_first(row.get("priority_tier")) or "").strip(), 99),
        str(_first(row.get("asset_id")) or ""),
        str(_first(row.get("finding_key")) or ""),
        str(_first(row.get("package")) or ""),
    )


def _row_from_verdict(v: dict) -> dict:
    row = {k: _first(v.get(k)) for k in (
        "cve_id", "priority_tier", "priority_score", "confidence",
        "rationale", "recommended_action", "recommended_mitigations",
        "attck_techniques", "exploitability_signal", "analysis_source",
        "analysed_at", "title", "package", "vendor",
        "installed_version", "severity", "epss", "kev",
        "exposure_zone", "cwe_id", "grounding")}
    # Preserve list-shaped fields rather than collapsing them through _first.
    for list_key in ("recommended_mitigations", "attck_techniques", "grounding"):
        raw = v.get(list_key)
        if isinstance(raw, list):
            row[list_key] = raw
    row["priority_score"] = _as_int(v.get("priority_score"), 0)
    row["analysed_at"] = _as_int(v.get("analysed_at"), 0)
    row["has_verdict"] = True
    # A stored explanation rides along only while it still describes
    # this verdict. One written against an earlier signature is not
    # served: the page would render a confident paragraph about inputs
    # that have since moved.
    if v.get("explanation") and v.get("explanation_sig") == v.get("sig"):
        row["explanation"] = _first(v.get("explanation"))
        row["explained_at"] = _first(v.get("explained_at"))
    return row


def _merge_current_and_cache(cur: dict, cached: dict | None,
                             finding_count: int = 1,
                             asset_count: int = 0) -> dict:
    """Combine highest-scoring current finding with cached CVE verdict details."""
    if cached is not None:
        row = _row_from_verdict(cached)
    else:
        tier = str(_first(cur.get("priority_tier")) or "")
        src = str(_first(cur.get("analysis_source")) or "")
        is_t0 = _is_t0_source(src)
        row = {
            "cve_id": str(_first(cur.get("cve_id")) or ""),
            "priority_tier": tier,
            "priority_score": 0,
            "confidence": 0.9 if is_t0 else "",
            "rationale": ("Deterministic rule: %s." % tier) if is_t0 and tier else "",
            "recommended_action": "patch-now" if (is_t0 and tier == "P0") else ("monitor" if is_t0 else ""),
            "recommended_mitigations": [],
            "attck_techniques": [],
            "exploitability_signal": "",
            "analysis_source": src,
            "analysed_at": 0,
            "title": "",
            "package": "",
            "vendor": "",
            "installed_version": "",
            "severity": "",
            "epss": "",
            "kev": "",
            "exposure_zone": "",
            "cwe_id": "",
            "grounding": [],
            "has_verdict": False,
        }

    # Current highest-scoring finding overrides current score, tier and asset context.
    row["cve_id"] = str(_first(cur.get("cve_id")) or row.get("cve_id") or "")
    row["priority_score"] = _as_int(cur.get("priority_score"), row.get("priority_score", 0))
    row["priority_tier"] = str(_first(cur.get("priority_tier")) or row.get("priority_tier") or "")

    cur_zone = str(_first(cur.get("exposure_zone")) or "").strip()
    if cur_zone:
        row["exposure_zone"] = cur_zone
    cur_pkg = str(_first(cur.get("package")) or "").strip()
    if cur_pkg:
        row["package"] = cur_pkg
    cur_src = str(_first(cur.get("analysis_source")) or "").strip()
    if cur_src:
        row["analysis_source"] = cur_src
    cur_at = _as_int(cur.get("analysed_at"), 0)
    if cur_at > 0:
        row["analysed_at"] = cur_at

    row["asset_id"] = str(_first(cur.get("asset_id")) or "").strip()
    row["finding_key"] = str(_first(cur.get("finding_key")) or "").strip()
    row["finding_count"] = int(finding_count)
    row["asset_count"] = int(asset_count)
    return row


class AIStatusHandler(PersistentServerConnectionApplication):
    def __init__(self, _command_line=None, _command_arg=None):
        super().__init__()

    def handle(self, in_string):
        if isinstance(in_string, (bytes, bytearray)):
            in_string = in_string.decode("utf-8")
        try:
            request = json.loads(in_string)
        except Exception:
            return _reply(400, {"error": "request body was not valid JSON"})
        try:
            session_key = request.get("session", {}).get("authtoken")
            if not session_key:
                raise PermissionError("no session token")
            service = client.connect(
                token=session_key, owner="nobody", app="riskability",
                host=request.get("server", {}).get("hostname") or "localhost",
                port=request.get("server", {}).get("port") or 8089,
                scheme="https")
            enabled = False
            try:
                for row in service.kvstore[STATE_COLLECTION].data.query(
                        **{"query": json.dumps({"_key": "ai_enabled"})}):
                    enabled = str(row.get("enabled", "0")) in ("1", "true")
            except Exception:
                enabled = False
            reply = {"enabled": enabled, "can_explain": _can_explain(service)}
            if enabled:
                reply["overview"] = _overview_from_kv(service)
            return _reply(200, reply)
        except PermissionError as exc:
            return _reply(401, {"error": str(exc)})
        except Exception as exc:
            return _reply(500, {"error": str(exc)})
