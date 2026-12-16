#!/usr/bin/env python3
"""Offline scale and semantic tests for Riskability inventory, findings and lifecycle SPL.

Verifies two layers without Docker or a live Splunk instance:
  1. Shipped conf contracts in app/riskability/default/macros.conf,
     savedsearches.conf, transforms.conf and collections.conf:
       - no silent join/append subsearch caps in dirty inventory selection,
         archived-finding marking, EOL lifecycle, host-address coverage,
         scanstate arrival accounting, or Windows patch level;
       - no redundant full inventory/meta/state scans where eliminated;
       - complete field preservation for KV Store upserts (all fields in
         riskability_findings_state_lookup fields_list);
       - strict conf continuation syntax (conf_lint);
       - indexer-distributable pre-reduction before search-head appends.
  2. Behavioral / semantic simulations (including >50,000-row cases that would
     silently truncate under Splunk's default join/append subsearch caps) and
     integration with RiskabilityMatchCommand for dirty-batch receipts.
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app" / "riskability"
MACROS_PATH = APP / "default" / "macros.conf"
SEARCHES_PATH = APP / "default" / "savedsearches.conf"
TRANSFORMS_PATH = APP / "default" / "transforms.conf"
COLLECTIONS_PATH = APP / "default" / "collections.conf"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(APP / "bin"))

import conf_lint  # noqa: E402
from riskability_match import RiskabilityMatchCommand  # noqa: E402


def _parse_stanzas(text: str) -> dict[str, dict[str, str]]:
    """Parse a Splunk .conf file joining backslash continuations per stanza."""
    stanzas: dict[str, dict[str, str]] = {}
    current = None
    key = None
    buf: list[str] = []

    def flush():
        nonlocal key, buf
        if current is not None and key is not None:
            stanzas[current][key] = " ".join(" ".join(buf).split())
        key = None
        buf = []

    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if key is not None:
            if conf_lint.continues(line):
                buf.append(line[:-1].strip())
            else:
                buf.append(line.strip())
                flush()
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"^\[([^\]]+)\]\s*$", stripped)
        if m:
            flush()
            current = m.group(1)
            stanzas.setdefault(current, {})
            continue
        if current is not None and "=" in line:
            k, v = line.split("=", 1)
            key = k.strip()
            v = v.strip()
            if conf_lint.continues(v):
                buf = [v[:-1].strip()]
            else:
                stanzas[current][key] = " ".join(v.split())
                key = None
                buf = []
    flush()
    return stanzas


def _has_join(spl: str) -> bool:
    return re.search(r"\|\s*join\b", spl) is not None


def _has_append_subsearch(spl: str) -> bool:
    return re.search(r"\|\s*append\s*\[", spl) is not None


def _fields_list(transforms: dict[str, dict[str, str]], lookup_name: str) -> list[str]:
    raw = transforms[lookup_name]["fields_list"]
    return [f.strip() for f in raw.split(",") if f.strip()]


class ConfContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.macros_text = MACROS_PATH.read_text(encoding="utf-8")
        cls.searches_text = SEARCHES_PATH.read_text(encoding="utf-8")
        cls.transforms_text = TRANSFORMS_PATH.read_text(encoding="utf-8")
        cls.collections_text = COLLECTIONS_PATH.read_text(encoding="utf-8")
        cls.macros = _parse_stanzas(cls.macros_text)
        cls.searches = _parse_stanzas(cls.searches_text)
        cls.transforms = _parse_stanzas(cls.transforms_text)
        cls.collections = _parse_stanzas(cls.collections_text)

    def test_conf_lint_clean(self):
        for p in (MACROS_PATH, SEARCHES_PATH, TRANSFORMS_PATH, COLLECTIONS_PATH):
            self.assertEqual(conf_lint.lint(str(p)), [], f"conf_lint failed on {p}")

    def test_dirty_inventory_single_pass_no_join(self):
        dirty_inv = self.macros["riskability_dirty_inventory"]["definition"]
        dirty_hosts = self.macros["riskability_dirty_hosts"]["definition"]
        dirty_filter = self.macros["riskability_dirty_filter"]["definition"]

        self.assertFalse(_has_join(dirty_inv), "riskability_dirty_inventory must not use join")
        self.assertFalse(_has_append_subsearch(dirty_inv))
        self.assertNotIn("riskability_dirty_hosts", dirty_inv,
                         "must not trigger a second inventory scan via riskability_dirty_hosts")
        self.assertEqual(dirty_inv.count("`riskability_inventory_digest`"), 1)
        self.assertIn("| `riskability_dirty_filter`", dirty_inv)
        self.assertIn("| `riskability_dirty_filter`", dirty_hosts)
        self.assertFalse(dirty_filter.lstrip().startswith("|"),
                         "eval-starting helper macro must omit leading pipe")
        # 5,000-host batch cap via contiguous sort + transition counter
        self.assertIn("| sort 0 - n_components hostname", dirty_inv)
        self.assertIn("streamstats current=f window=1 last(hostname) AS rk_prev_host", dirty_inv)
        self.assertIn("streamstats sum(rk_new_host) AS rk_host_rank", dirty_inv)
        self.assertIn("| where rk_host_rank <= 5000", dirty_inv)
        self.assertIn('| where coalesce(role,"")==""', dirty_inv)
        self.assertIn("eventstats count AS components_expected BY hostname", dirty_inv)
        # Fresh-install & empty-string safety in shared dirty predicate
        self.assertIn("riskability_feedstate_lookup", dirty_filter)
        self.assertIn("riskability_matchstate_lookup", dirty_filter)
        self.assertIn("`riskability_matcher_version`", dirty_filter)
        self.assertIn("`riskability_rematch_floor`", dirty_filter)
        self.assertIn("tonumber(rk_prev_matched_at)", dirty_filter)

    def test_mark_archived_findings_no_join_full_fields_and_reopen_guards(self):
        stanza = self.searches["Riskability - mark archived findings for deletion"]
        spl = stanza["search"]

        self.assertFalse(_has_join(spl), "mark archived findings must not use join")
        self.assertFalse(_has_append_subsearch(spl))
        # Must start from archive index (not a full inputlookup of findings_state)
        self.assertTrue(
            spl.startswith("sourcetype=riskability:findings:archive index=`riskability_index_archive`"),
            f"unexpected base search: {spl[:100]}",
        )
        self.assertNotIn("| inputlookup riskability_findings_state_lookup", spl)
        self.assertIn("lookup riskability_findings_state_lookup _key AS finding_key OUTPUT", spl)

        # Every single field in transforms.conf [riskability_findings_state_lookup]
        # must be preserved by the lookup OUTPUT + _key/finding_key/archived so KV
        # upsert never strips columns.
        m = re.search(
            r"lookup riskability_findings_state_lookup _key AS finding_key OUTPUT (.*?)\|",
            spl,
        )
        self.assertIsNotNone(m, "lookup OUTPUT clause missing")
        output_clause = m.group(1)
        output_fields = set()
        for part in output_clause.split(","):
            tok = part.strip().split()[0]
            output_fields.add(tok)
        expected_fields = set(_fields_list(self.transforms, "riskability_findings_state_lookup"))
        preserved = output_fields | {"_key", "finding_key", "archived"}
        missing = sorted(expected_fields - preserved)
        self.assertEqual(missing, [], f"fields stripped on KV upsert: {missing}")

        # Missing, already-archived, reopened, and returned-host guards
        self.assertIn('isnotnull(rk_existing_key) AND rk_existing_key != ""', spl)
        self.assertIn('isnull(rk_prev_archived) OR rk_prev_archived == ""', spl)
        self.assertIn("tonumber(last_match_run) <= tonumber(archived)", spl)
        self.assertIn("tonumber(last_match_run) <= tonumber(rk_arch_run)", spl)
        self.assertIn("tonumber(closed_at) <= tonumber(archived)", spl)
        self.assertIn('coalesce(status, "") == "open" AND coalesce(rk_arch_status, "") != "open"', spl)
        self.assertIn('coalesce(rk_arch_reason, "") == "host_retired"', spl)
        self.assertIn("lookup riskability_hoststate_lookup hostname OUTPUT host_last_scan AS rk_live_hls", spl)
        self.assertIn("outputlookup append=true riskability_findings_state_lookup", spl)

    def test_eol_lifecycle_no_joins_unified_stream(self):
        spl = self.searches["Riskability - roll up software support lifecycles"]["search"]
        self.assertFalse(_has_join(spl), "EOL lifecycle must not use join subsearches")
        self.assertFalse(_has_append_subsearch(spl))
        self.assertIn("| inputlookup append=true riskability_exposure_lookup", spl)
        self.assertIn("| inputlookup append=true riskability_config_lookup", spl)
        self.assertIn('| inputlookup append=true riskability_findings_state_lookup where accepted="1"', spl)
        self.assertIn('rex field=purl "/(?<rk_cfg_name>[^/@]+)@"', spl)
        self.assertIn("eventstats min(rk_exp_rung) AS rk_listen", spl)
        self.assertIn("where rk_src_row == \"eol\" AND coalesce(rk_has_acc, 0) == 0", spl)
        # Preserve carry-forward merge and retirement gate
        self.assertIn("| inputlookup append=true riskability_eolstate_lookup", spl)
        self.assertIn("`riskability_host_retire_days`", spl)

    def test_host_address_coverage_no_append_no_index_scan(self):
        stanza = self.searches["Riskability - snapshot host address coverage"]
        spl = stanza["search"]
        self.assertFalse(_has_join(spl))
        self.assertFalse(_has_append_subsearch(spl), "must not use append subsearch")
        self.assertNotIn("riskability_index_meta", spl, "must not re-scan meta index")
        self.assertIn("lookup riskability_scanstate_lookup hostname OUTPUT swinv_version, schema_version", spl)
        # scanstate lookup must declare both fields and be accelerated on hostname
        scanstate_fields = set(_fields_list(self.transforms, "riskability_scanstate_lookup"))
        self.assertTrue({"hostname", "swinv_version", "schema_version"} <= scanstate_fields)
        self.assertIn('{"hostname": 1}', self.collections["riskability_scanstate"]["accelerated_fields.host"])
        self.assertIn("outputlookup riskability_hostaddr_hoststate_lookup", spl)

    def test_scanstate_snapshot_no_join_distributable_stats(self):
        spl = self.searches["Riskability - snapshot what the collector said it found"]["search"]
        self.assertFalse(_has_join(spl), "scanstate snapshot must not use join subsearch")
        self.assertFalse(_has_append_subsearch(spl))
        # Distributable stats must run before any eventstats
        self.assertLess(spl.index("| stats count AS rk_n"), spl.index("| eventstats "))
        self.assertIn("eventstats sum(rk_arr) AS arrived_components BY hostname", spl)
        self.assertIn("spath input=rk_hb_raw path=counts.component output=said_components", spl)
        self.assertIn("`riskability_append_evidence(summary)`", spl)
        self.assertIn("outputlookup riskability_scanstate_lookup", spl)

    def test_host_scan_times_distributable_stats_before_append(self):
        spl = self.searches["Riskability - snapshot host scan times"]["search"]
        self.assertFalse(_has_join(spl))
        self.assertFalse(_has_append_subsearch(spl))
        self.assertLess(
            spl.index("| stats max(_time) AS host_last_scan"),
            spl.index("| `riskability_append_evidence(summary)`"),
            "indexer-distributable stats must precede search-head append_evidence",
        )

    def test_components_by_ecosystem_no_dead_fleet_eventstats(self):
        spl = self.searches["Riskability - snapshot components by ecosystem"]["search"]
        self.assertNotIn("f_components", spl)
        self.assertNotIn("f_instances", spl)
        self.assertIn("| stats dc(name) AS components, count AS instances", spl)
        # Single surviving __fleet__ rollup after carry-forward merge
        self.assertEqual(spl.count('hostname = "__fleet__"'), 1)

    def test_windows_patch_level_no_append_subsearch(self):
        spl = self.searches["Riskability - snapshot Windows patch level"]["search"]
        self.assertFalse(_has_join(spl))
        self.assertFalse(_has_append_subsearch(spl))
        self.assertIn("| inputlookup append=true riskability_winpatch_lookup", spl)
        self.assertIn("tonumber(ubr)", spl)


# ---------------------------------------------------------------------------
# Pure-Python SPL semantic mirrors & scale simulations
# ---------------------------------------------------------------------------

def _rematch_floor(now_ts: float, hostname: str) -> float:
    offset = int(hashlib.md5(hostname.encode("utf-8")).hexdigest()[:5], 16) % 86400
    return (now_ts - 86400) - offset


def simulate_dirty_inventory(
    rows: list[dict],
    feed_gen: object,
    matchstate: dict[str, dict],
    matcher_version: str,
    now_ts: float,
    batch_cap: int = 5000,
) -> list[dict]:
    """Mirror riskability_dirty_inventory (single pass, no join, batch_cap hosts)."""
    rk_gen = "none" if (feed_gen is None or feed_gen == "") else str(feed_gen)
    dirty = []
    for r in rows:
        host = r.get("hostname")
        if not host:
            continue
        ms = matchstate.get(host, {})
        prev_digest = ms.get("digest")
        prev_gen_raw = ms.get("feed_gen")
        prev_mv_raw = ms.get("matcher_version")
        prev_matched = ms.get("matched_at")
        rk_prev_gen = "none" if (prev_gen_raw is None or prev_gen_raw == "") else str(prev_gen_raw)
        rk_prev_mv = "none" if (prev_mv_raw is None or prev_mv_raw == "") else str(prev_mv_raw)

        is_dirty = (
            prev_digest is None
            or prev_digest == ""
            or prev_digest != r["digest"]
            or rk_prev_gen != rk_gen
            or rk_prev_mv != matcher_version
            or prev_matched is None
            or prev_matched == ""
            or float(prev_matched) < _rematch_floor(now_ts, host)
        )
        if is_dirty:
            dirty.append(dict(r))

    # | sort 0 - n_components hostname
    dirty.sort(key=lambda r: (-int(r["n_components"]), r["hostname"]))

    # streamstats host-transition ranker
    selected = []
    prev_host = None
    rank = 0
    for r in dirty:
        if prev_host is None or r["hostname"] != prev_host:
            rank += 1
            prev_host = r["hostname"]
        if rank <= batch_cap:
            selected.append(r)

    # | where coalesce(role,"")==""
    selected = [r for r in selected if (r.get("role") or "") == ""]

    # | eventstats count AS components_expected BY hostname
    counts: dict[str, int] = {}
    for r in selected:
        counts[r["hostname"]] = counts.get(r["hostname"], 0) + 1
    for r in selected:
        r["components_expected"] = counts[r["hostname"]]
        r["matcher_version"] = matcher_version
    return selected


def simulate_mark_archived(
    archive_events: list[dict],
    findings_state: dict[str, dict],
    hoststate: dict[str, dict],
    retire_days: int = 180,
) -> dict[str, dict]:
    """Mirror [Riskability - mark archived findings for deletion]."""
    # stats max(tonumber(archived_at)) AS archived, latest(expire_reason),
    #       max(tonumber(last_match_run)), latest(status) BY finding_key
    grouped: dict[str, list[dict]] = {}
    for ev in archive_events:
        k = ev.get("finding_key")
        if k:
            grouped.setdefault(k, []).append(ev)

    upserts: dict[str, dict] = {}
    for k, evs in grouped.items():
        # Sort by _time ascending so latest() is last element
        evs_sorted = sorted(evs, key=lambda e: float(e.get("_time", e.get("archived_at") or 0)))
        arch_nums = [float(e["archived_at"]) for e in evs_sorted if e.get("archived_at") not in (None, "")]
        if not arch_nums:
            continue
        archived = max(arch_nums)
        run_nums = [float(e["last_match_run"]) for e in evs_sorted if e.get("last_match_run") not in (None, "")]
        rk_arch_run = max(run_nums) if run_nums else None
        rk_arch_reason = next(
            (e["expire_reason"] for e in reversed(evs_sorted) if e.get("expire_reason") is not None),
            None,
        )
        rk_arch_status = next(
            (e["status"] for e in reversed(evs_sorted) if e.get("status") is not None),
            None,
        )

        # Primary-key lookup against findings_state
        doc = findings_state.get(k)
        if not doc or not doc.get("finding_key"):
            continue
        if doc.get("archived") not in (None, ""):
            continue

        last_match_run = doc.get("last_match_run")
        closed_at = doc.get("closed_at")
        status = doc.get("status")
        live_hls = (hoststate.get(doc.get("hostname", "")) or {}).get("host_last_scan")

        if last_match_run not in (None, "") and float(last_match_run) > archived:
            continue
        if rk_arch_run is not None and last_match_run not in (None, "") and float(last_match_run) > rk_arch_run:
            continue
        if closed_at not in (None, "") and float(closed_at) > archived:
            continue
        if (status or "") == "open" and (rk_arch_status or "") != "open":
            continue
        if not ((rk_arch_reason or "") == "host_retired" or (status is not None and status != "open")):
            continue
        if (rk_arch_reason or "") == "host_retired" and live_hls not in (None, ""):
            if (archived - float(live_hls)) <= retire_days * 86400:
                continue

        out = dict(doc)
        out["_key"] = k
        out["archived"] = archived
        upserts[k] = out
    return upserts


def simulate_eol_enrichment(
    eol_rows: list[dict],
    exposure_rows: list[dict],
    config_rows: list[dict],
    accepted_rows: list[dict],
) -> list[dict]:
    """Mirror the stream-unified exposure/config/accepted stage of EOL rollup."""
    exp_rung: dict[tuple[str, str], int] = {}
    for e in exposure_rows:
        pkg = e.get("package") or ""
        if not pkg:
            continue
        key = (e["hostname"], pkg)
        r = 2 if (e.get("bind_scope") or "").lower() == "loopback" else 1
        exp_rung[key] = min(exp_rung[key], r) if key in exp_rung else r

    cfg_kinds: dict[tuple[str, str], set[str]] = {}
    cfg_seen: set[tuple[str, str]] = set()
    for c in config_rows:
        m = re.search(r"/([^/@]+)@", c.get("purl") or "")
        if not m:
            continue
        key = (c["hostname"], m.group(1))
        cfg_seen.add(key)
        if c.get("kind") is not None:
            cfg_kinds.setdefault(key, set()).add(c["kind"])

    accepted: set[tuple[str, str]] = set()
    for a in accepted_rows:
        pkg = a.get("package") or ""
        if pkg:
            accepted.add((a["hostname"], pkg))

    out = []
    for row in eol_rows:
        key = (row["hostname"], row["name"])
        if key in accepted:
            continue
        rk_listen = exp_rung.get(key)
        rk_conf = 4 if key in cfg_seen else None
        kinds = sorted(cfg_kinds.get(key, set()))
        rk_kinds = ", ".join(kinds) if kinds else None
        rung = rk_listen if rk_listen is not None else (rk_conf if rk_conf is not None else 5)
        if rung == 1:
            reach = "listening on a routable address"
        elif rung == 2:
            reach = "listening on loopback only"
        elif rung == 4:
            reach = "configured to run: " + (rk_kinds if rk_kinds is not None else "scheduled or started")
        else:
            reach = "installed only, nothing observed it run"
        out.append(dict(row, rung=rung, reach=reach))
    return out


def simulate_hostaddr_coverage(
    hosts_seen: list[str],
    hostaddr_rows: list[dict],
    scanstate: dict[str, dict],
) -> dict[str, dict]:
    """Mirror [Riskability - snapshot host address coverage]."""
    by_host: dict[str, list[dict]] = {h: [] for h in hosts_seen}
    for r in hostaddr_rows:
        if r["hostname"] in by_host:
            by_host[r["hostname"]].append(r)

    out = {}
    for h, rows in by_host.items():
        addr_rows = [r for r in rows if r.get("address") is not None]
        v4 = sum(1 for r in rows if r.get("family") == "ipv4")
        v6 = sum(1 for r in rows if r.get("family") == "ipv6")
        contested = sum(1 for r in rows if int(r.get("claimants") or 1) > 1)
        srcs = sorted({r["addr_source"] for r in rows if r.get("addr_source")})
        ss = scanstate.get(h, {})
        sv = ss.get("swinv_version")
        sc = ss.get("schema_version")
        out[h] = {
            "_key": h,
            "hostname": h,
            "addresses": len(addr_rows),
            "ipv4_addresses": v4,
            "ipv6_addresses": v6,
            "contested_addresses": contested,
            "addr_source": " ".join(srcs) if addr_rows else "none",
            "swinv_version": sv if (sv is not None and sv != "") else "unknown",
            "schema_version": sc if (sc is not None and sc != "") else "unknown",
        }
    return out


def simulate_scanstate(
    heartbeats: list[dict],
    components: list[dict],
) -> dict[str, dict]:
    """Mirror single-pass indexer-reduced [Riskability - snapshot what the collector said it found]."""
    # Indexer stats BY hostname, rk_is_hb, rk_scan_key
    hb_groups: dict[tuple[str, str], dict] = {}
    for h in heartbeats:
        k = (h["hostname"], str(h["_time"]))
        hb_groups[k] = dict(h)  # latest wins

    comp_groups: dict[tuple[str, str], int] = {}
    for c in components:
        if c.get("scanned_at") is None:
            continue
        k = (c["hostname"], str(c["scanned_at"]))
        comp_groups[k] = comp_groups.get(k, 0) + 1

    newest_hb: dict[str, float] = {}
    for (host, _), hb in hb_groups.items():
        newest_hb[host] = max(newest_hb.get(host, -1.0), float(hb["_time"]))

    newest_comp: dict[str, str] = {}
    for (host, scan_key) in comp_groups:
        if host not in newest_comp or scan_key > newest_comp[host]:
            newest_comp[host] = scan_key

    out = {}
    for (host, _), hb in hb_groups.items():
        if float(hb["_time"]) < newest_hb[host]:
            continue
        arrived = comp_groups.get((host, newest_comp[host])) if host in newest_comp else None
        out[host] = {
            "hostname": host,
            "said_components": hb.get("said_components", hb.get("n_components")),
            "arrived_components": arrived if arrived is not None else hb.get("n_components"),
            "swinv_version": hb.get("swinv_version"),
            "schema_version": hb.get("schema_version"),
        }
    return out


class SemanticAndScaleTests(unittest.TestCase):
    def test_dirty_inventory_reasons_and_fresh_install(self):
        now = 1_800_000_000.0
        mv = "2026.12.15.1"
        rows = [
            {"hostname": "clean-host", "digest": "d1", "n_components": 1, "role": "", "name": "pkg"},
            {"hostname": "new-host", "digest": "d2", "n_components": 1, "role": "", "name": "pkg"},
            {"hostname": "changed-digest", "digest": "d3-new", "n_components": 1, "role": "", "name": "pkg"},
            {"hostname": "feed-bumped", "digest": "d4", "n_components": 1, "role": "", "name": "pkg"},
            {"hostname": "mv-bumped", "digest": "d5", "n_components": 1, "role": "", "name": "pkg"},
            {"hostname": "floor-expired", "digest": "d6", "n_components": 1, "role": "", "name": "pkg"},
            {"hostname": "empty-matched-at", "digest": "d7", "n_components": 1, "role": "", "name": "pkg"},
            {"hostname": "installer-only", "digest": "d8", "n_components": 1, "role": "installer", "name": "setup.exe"},
        ]
        matchstate = {
            "clean-host": {"digest": "d1", "feed_gen": "5", "matcher_version": mv, "matched_at": now - 3600},
            "changed-digest": {"digest": "d3-old", "feed_gen": "5", "matcher_version": mv, "matched_at": now - 3600},
            # Fresh install: host was previously checkpointed before any feed existed (null feed_gen)
            "feed-bumped": {"digest": "d4", "feed_gen": None, "matcher_version": mv, "matched_at": now - 3600},
            "mv-bumped": {"digest": "d5", "feed_gen": "5", "matcher_version": "2025.01.01", "matched_at": now - 3600},
            "floor-expired": {"digest": "d6", "feed_gen": "5", "matcher_version": mv, "matched_at": now - 200_000},
            "empty-matched-at": {"digest": "d7", "feed_gen": "5", "matcher_version": mv, "matched_at": ""},
        }
        got = simulate_dirty_inventory(rows, feed_gen=5, matchstate=matchstate, matcher_version=mv, now_ts=now)
        hosts = {r["hostname"] for r in got}
        self.assertEqual(
            hosts,
            {"new-host", "changed-digest", "feed-bumped", "mv-bumped", "floor-expired", "empty-matched-at"},
        )
        self.assertNotIn("clean-host", hosts)
        self.assertNotIn("installer-only", hosts)

    def test_dirty_inventory_5000_cap_and_matcher_receipt_integrity(self):
        now = 1_800_000_000.0
        mv = "2026.12.15.1"
        # 5,200 dirty hosts, each with 2 components (+ 1 installer on even hosts)
        rows = []
        for i in range(5200):
            h = f"host-{i:05d}"
            n_comp = 3 if (i % 2 == 0) else 2
            rows.append({"hostname": h, "digest": f"D{i}", "n_components": n_comp, "role": "", "name": "a", "type": "npm", "version": "1.0"})
            rows.append({"hostname": h, "digest": f"D{i}", "n_components": n_comp, "role": "", "name": "b", "type": "npm", "version": "1.0"})
            if i % 2 == 0:
                rows.append({"hostname": h, "digest": f"D{i}", "n_components": n_comp, "role": "installer", "name": "setup.exe", "type": "binary", "version": "1.0"})

        selected = simulate_dirty_inventory(rows, feed_gen=7, matchstate={}, matcher_version=mv, now_ts=now, batch_cap=5000)
        by_host: dict[str, list[dict]] = {}
        for r in selected:
            by_host.setdefault(r["hostname"], []).append(r)

        # Exactly 5,000 hosts selected, none split, largest n_components (3) prioritized first
        self.assertEqual(len(by_host), 5000)
        for h, hrows in by_host.items():
            self.assertEqual(len(hrows), 2)
            self.assertTrue(all(r["components_expected"] == 2 for r in hrows))
        # All 2,600 3-component hosts must be in the batch; the last 200 2-component hosts wait
        self.assertIn("host-05198", by_host)
        self.assertNotIn("host-05199", by_host)

        # Feed a slice through real RiskabilityMatchCommand to confirm receipts complete cleanly
        cmd = RiskabilityMatchCommand()
        cmd.emit_receipts = True
        cmd._generation = 7
        cmd.gen_record = lambda **kw: kw
        cmd._candidates = lambda wanted: None
        sample = selected[:20]  # 10 hosts x 2 components
        receipts = list(cmd.transform(sample))
        self.assertEqual(len(receipts), 10)
        self.assertTrue(all(r["record_type"] == "match_receipt" and r["components_matched"] == 2 for r in receipts))

    def test_mark_archived_never_marks_missing_reopened_or_returned_and_scales_past_50k(self):
        now = 1_800_000_000.0
        base_doc = {
            "first_seen": now - 90 * 86400,
            "last_seen": now - 40 * 86400,
            "first_version": "1.0",
            "last_version": "1.0",
            "cve_id": "CVE-2026-0001",
            "package": "openssl",
            "ecosystem": "deb",
            "path": "/usr/lib/libssl.so",
            "scope": "host",
            "scope_id": "",
            "fixed_version": "1.1",
            "confidence": "high",
            "match_authority": "distro",
            "severity": "high",
            "epss": "0.5",
            "kev_added": "",
            "kev_due": "",
            "url": "https://example.test",
            "title": "example",
            "times_seen": 5,
            "current_version": "1.1",
            "host_last_scan": now - 3600,
            "host_last_matched": now - 3600,
            "is_current": 0,
            "mitigation": "1.0 -> 1.1",
            "closure_reason": "upgraded",
            "age_days": 90.0,
            "accepted": "0",
            "exception_key": "",
            "exception_expires_at": "",
            "first_found": now - 90 * 86400,
            "match_id": "m1",
            "inventory_source": "swinv",
            "installation_id": "",
        }
        findings_state = {
            "ok-closed": dict(base_doc, finding_key="ok-closed", hostname="h1", status="mitigated", last_match_run=now - 40 * 86400, closed_at=now - 35 * 86400),
            "ok-retired": dict(base_doc, finding_key="ok-retired", hostname="h-gone", status="unknown", last_match_run=now - 200 * 86400, closed_at=now - 190 * 86400),
            "already-marked": dict(base_doc, finding_key="already-marked", hostname="h1", status="mitigated", last_match_run=now - 40 * 86400, closed_at=now - 35 * 86400, archived=now - 3600),
            "reopened-open": dict(base_doc, finding_key="reopened-open", hostname="h1", status="open", last_match_run=now - 10, closed_at=None),
            "reopened-catchup": dict(base_doc, finding_key="reopened-catchup", hostname="h1", status="open", last_match_run=now - 400, closed_at=None),
            "reopened-then-reclosed": dict(base_doc, finding_key="reopened-then-reclosed", hostname="h1", status="mitigated", last_match_run=now - 20, closed_at=now - 10),
            "retired-host-returned": dict(base_doc, finding_key="retired-host-returned", hostname="h-back", status="unknown", last_match_run=now - 200 * 86400, closed_at=now - 190 * 86400),
            "legacy-closed": dict(base_doc, finding_key="legacy-closed", hostname="h1", status="removed", last_match_run=now - 40 * 86400, closed_at=now - 35 * 86400),
            "legacy-reopened": dict(base_doc, finding_key="legacy-reopened", hostname="h1", status="open", last_match_run=now - 40 * 86400, closed_at=None),
        }
        hoststate = {
            "h1": {"host_last_scan": now - 300},
            "h-gone": {"host_last_scan": now - 200 * 86400},
            "h-back": {"host_last_scan": now - 60},  # returned right after archive!
        }
        archive_time = now - 300
        archive_events = [
            {"finding_key": "ok-closed", "archived_at": archive_time, "expire_reason": "closed_aged_out", "last_match_run": now - 40 * 86400, "status": "mitigated"},
            {"finding_key": "ok-retired", "archived_at": archive_time, "expire_reason": "host_retired", "last_match_run": now - 200 * 86400, "status": "unknown"},
            {"finding_key": "missing-already-deleted", "archived_at": archive_time, "expire_reason": "closed_aged_out", "last_match_run": now - 40 * 86400, "status": "mitigated"},
            {"finding_key": "already-marked", "archived_at": archive_time, "expire_reason": "closed_aged_out", "last_match_run": now - 40 * 86400, "status": "mitigated"},
            {"finding_key": "reopened-open", "archived_at": archive_time, "expire_reason": "closed_aged_out", "last_match_run": now - 40 * 86400, "status": "mitigated"},
            {"finding_key": "reopened-catchup", "archived_at": archive_time, "expire_reason": "closed_aged_out", "last_match_run": now - 40 * 86400, "status": "mitigated"},
            {"finding_key": "reopened-then-reclosed", "archived_at": archive_time, "expire_reason": "closed_aged_out", "last_match_run": now - 40 * 86400, "status": "mitigated"},
            {"finding_key": "retired-host-returned", "archived_at": archive_time, "expire_reason": "host_retired", "last_match_run": now - 200 * 86400, "status": "unknown"},
            # Upgrade / legacy archive events lacking expire_reason/status/last_match_run
            {"finding_key": "legacy-closed", "archived_at": archive_time},
            {"finding_key": "legacy-reopened", "archived_at": archive_time},
        ]

        upserts = simulate_mark_archived(archive_events, findings_state, hoststate)
        self.assertEqual(set(upserts.keys()), {"ok-closed", "ok-retired", "legacy-closed"})
        self.assertEqual(upserts["ok-closed"]["title"], "example")
        self.assertEqual(upserts["ok-closed"]["archived"], archive_time)
        self.assertNotIn("missing-already-deleted", upserts)
        self.assertNotIn("reopened-open", upserts)
        self.assertNotIn("reopened-catchup", upserts)
        self.assertNotIn("reopened-then-reclosed", upserts)
        self.assertNotIn("retired-host-returned", upserts)
        self.assertNotIn("legacy-reopened", upserts)

        # Scale check: 55,000 archived rows (exceeds Splunk's 50,000 join cap)
        big_state = {}
        big_arch = []
        for i in range(55_000):
            k = f"k-{i}"
            big_state[k] = dict(base_doc, finding_key=k, hostname="h1", status="mitigated", last_match_run=now - 40 * 86400, closed_at=now - 35 * 86400)
            big_arch.append({"finding_key": k, "archived_at": archive_time, "expire_reason": "closed_aged_out", "last_match_run": now - 40 * 86400, "status": "mitigated"})
        big_upserts = simulate_mark_archived(big_arch, big_state, hoststate)
        self.assertEqual(len(big_upserts), 55_000)

    def test_eol_lifecycle_precedence_and_scale_past_50k(self):
        eol_rows = [
            {"hostname": "h1", "name": "nginx"},
            {"hostname": "h1", "name": "redis"},
            {"hostname": "h1", "name": "cron"},
            {"hostname": "h1", "name": "nokind"},
            {"hostname": "h1", "name": "idle"},
            {"hostname": "h1", "name": "accepted-pkg"},
            {"hostname": "h-tail", "name": "tail-pkg"},
        ]
        # >50,000 filler exposure/config/accepted rows before h-tail
        exposure = [{"hostname": f"fill-{i}", "package": "p", "bind_scope": "wildcard"} for i in range(52_000)]
        exposure.extend([
            {"hostname": "h1", "package": "nginx", "bind_scope": "loopback"},
            {"hostname": "h1", "package": "nginx", "bind_scope": "wildcard"},
            {"hostname": "h1", "package": "redis", "bind_scope": "loopback"},
            {"hostname": "h-tail", "package": "tail-pkg", "bind_scope": "specific"},
            {"hostname": "h1", "package": "", "bind_scope": "wildcard"},
        ])
        config = [
            {"hostname": "h1", "purl": "pkg:deb/ubuntu/cron@3.0", "kind": "cron"},
            {"hostname": "h1", "purl": "pkg:deb/ubuntu/cron@3.0", "kind": "systemd-timer"},
            {"hostname": "h1", "purl": "pkg:deb/ubuntu/nokind@1.0", "kind": None},
            {"hostname": "h1", "purl": "invalid-no-version", "kind": "cron"},
        ]
        accepted = [{"hostname": "h1", "package": "accepted-pkg"}]

        res = {r["name"]: r for r in simulate_eol_enrichment(eol_rows, exposure, config, accepted)}
        self.assertNotIn("accepted-pkg", res)
        self.assertEqual(res["nginx"]["rung"], 1)
        self.assertEqual(res["nginx"]["reach"], "listening on a routable address")
        self.assertEqual(res["redis"]["rung"], 2)
        self.assertEqual(res["redis"]["reach"], "listening on loopback only")
        self.assertEqual(res["cron"]["rung"], 4)
        self.assertEqual(res["cron"]["reach"], "configured to run: cron, systemd-timer")
        self.assertEqual(res["nokind"]["rung"], 4)
        self.assertEqual(res["nokind"]["reach"], "configured to run: scheduled or started")
        self.assertEqual(res["idle"]["rung"], 5)
        self.assertEqual(res["idle"]["reach"], "installed only, nothing observed it run")
        self.assertEqual(res["tail-pkg"]["rung"], 1)

    def test_host_address_coverage_lookup_and_scale_past_50k(self):
        hosts = [f"h-{i:05d}" for i in range(55_000)]
        hostaddr = [
            {"hostname": "h-00000", "address": "10.0.0.1", "family": "ipv4", "claimants": 1, "addr_source": "listening-bind"},
            {"hostname": "h-00000", "address": "2001:db8::1", "family": "ipv6", "claimants": 2, "addr_source": "listening-bind"},
            {"hostname": "h-54999", "address": "10.9.9.9", "family": "ipv4", "claimants": 1, "addr_source": "host-inventory"},
        ]
        scanstate = {
            "h-00000": {"swinv_version": "0.9.6", "schema_version": "1.12"},
            "h-00001": {"swinv_version": "", "schema_version": None},
            "h-54999": {"swinv_version": "0.9.6", "schema_version": "1.12"},
        }
        cov = simulate_hostaddr_coverage(hosts, hostaddr, scanstate)
        self.assertEqual(len(cov), 55_000)
        self.assertEqual(cov["h-00000"]["addresses"], 2)
        self.assertEqual(cov["h-00000"]["ipv4_addresses"], 1)
        self.assertEqual(cov["h-00000"]["ipv6_addresses"], 1)
        self.assertEqual(cov["h-00000"]["contested_addresses"], 1)
        self.assertEqual(cov["h-00000"]["swinv_version"], "0.9.6")
        self.assertEqual(cov["h-00001"]["addresses"], 0)
        self.assertEqual(cov["h-00001"]["addr_source"], "none")
        self.assertEqual(cov["h-00001"]["swinv_version"], "unknown")
        self.assertEqual(cov["h-00001"]["schema_version"], "unknown")
        self.assertEqual(cov["h-54999"]["swinv_version"], "0.9.6")

    def test_scanstate_single_pass_arrival_accounting(self):
        hbs = [
            {"hostname": "h1", "_time": 100, "n_components": 5, "swinv_version": "0.9.5", "schema_version": "1.11"},
            {"hostname": "h1", "_time": 200, "n_components": 3, "swinv_version": "0.9.6", "schema_version": "1.12"},
            {"hostname": "h-quiet", "_time": 200, "n_components": 42, "swinv_version": "0.9.6", "schema_version": "1.12"},
        ]
        comps = [
            {"hostname": "h1", "scanned_at": "2026-08-23T05:00:00Z"},
            {"hostname": "h1", "scanned_at": "2026-08-23T05:00:00Z"},
            {"hostname": "h1", "scanned_at": "2026-08-23T06:00:00Z"},
            {"hostname": "h1", "scanned_at": "2026-08-23T06:00:00Z"},
            {"hostname": "h1", "scanned_at": "2026-08-23T06:00:00Z"},
            {"hostname": "h-no-hb", "scanned_at": "2026-08-23T06:00:00Z"},
        ]
        res = simulate_scanstate(hbs, comps)
        self.assertEqual(set(res.keys()), {"h1", "h-quiet"})
        self.assertEqual(res["h1"]["arrived_components"], 3)
        self.assertEqual(res["h1"]["swinv_version"], "0.9.6")
        # Unchanged host sending heartbeat only falls back to n_components
        self.assertEqual(res["h-quiet"]["arrived_components"], 42)


if __name__ == "__main__":
    unittest.main()
