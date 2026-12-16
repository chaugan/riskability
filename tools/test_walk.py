#!/usr/bin/env python3
"""Tests for the observed-jump walk: hops, the CVE-only reach, paths, the view,
and the Splunk ``riskabilitywalk`` command wrapper.

  python3 tools/test_walk.py

What is defended:

1. Ports collapse to one edge per host pair and the best rank wins (with
   deterministic tie-breaking independent of input row order).
2. Hops are per entry point and an edge nobody reaches is dropped. Entry points
   cannot appear as destinations.
3. The CVE-only reach stops at the first jump that is not CVE-enabled.
4. Paths never revisit a host, stop ``beyond_break`` jumps after the first
   break, are capped worst first, and report truncation from budget, max_paths,
   or fanout.
5. View-mode entry filtering walks directly from the active entry point(s),
   working identically on graded and raw rows without leaking other entries.
6. Pure cycle back-edges are pruned from views so they never manufacture phantom
   hops or pull unrelated upstream branches into a host-focused view, while
   non-dominated alternate paths stay intact.
7. Per-hop capping runs hop-by-hop with immediate re-walk so doomed deeper hosts
   cannot evict surviving ones, and focused hosts are pinned so filtering by
   host never drops the focused host.
8. Counts (total, matched, shown, filtered, capped, hidden) and freshness
   metadata (walked_at, min_walked_at, mixed_walked_at, latest/oldest seen) are
   mutually consistent.
9. Invalid options (unknown classes, out-of-range caps/hops, control chars) fail
   loudly rather than silently drawing an empty graph.
10. Multi-chunk execution of ``RiskabilityWalkCommand`` matches direct calls.
"""
from __future__ import annotations

import hashlib
import heapq
import random
import sys
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app" / "riskability" / "bin"))

from riskability import walk  # noqa: E402
import riskability_walk_cmd as walk_cmd  # noqa: E402

FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print("  ok   %s" % name)
    else:
        print("  FAIL %s%s" % (name, (" :: %s" % (detail,)) if detail else ""))
        FAILURES.append(name)


def check_raises(name, exc_type, fn):
    try:
        fn()
    except exc_type:
        print("  ok   %s" % name)
        return
    except Exception as exc:
        print("  FAIL %s :: raised %s instead of %s" % (name, type(exc).__name__, exc_type.__name__))
        FAILURES.append(name)
        return
    print("  FAIL %s :: did not raise %s" % (name, exc_type.__name__))
    FAILURES.append(name)


def edge(src, dst, rank, port="443", sessions=10, kind="host", wire="CVE-1", seen=100, proto="tcp"):
    return {"src": src, "dst": dst, "kind": kind, "port": port, "protocol": proto,
            "sessions": sessions, "edge_last_seen": seen, "rk_rank": rank,
            "wire_text": wire if rank == 3 else "", "foot_text": "CVE-9" if rank == 2 else ""}


# A chain from the internet edge: E -> a -> b -> c, all CVE-enabled; b also
# reaches d on a permitted flow only; d reaches e on a CVE; a also reaches f on
# a foothold jump. x -> y is a lateral flow nothing reaches.
ROWS = [
    edge("E", "a", 3, kind="entry", sessions=500),
    edge("E", "a", 0, port="8080", sessions=5, kind="entry"),
    edge("a", "b", 3, sessions=120),
    edge("b", "c", 3, sessions=80),
    edge("b", "d", 0, port="1433", sessions=60),
    edge("d", "e", 3, sessions=40),
    edge("a", "f", 2, port="3389", sessions=30),
    edge("x", "y", 3),
    edge("J", "b", 3, kind="entry", sessions=20),
]


def test_merge():
    edges, entries = walk.merge_edges(ROWS)
    e = edges[("E", "a")]
    check("merge: two ports become one edge", e["n_ports"] == 2 and e["ports"] == ["443", "8080"], e)
    check("merge: best rank wins and keeps its port", e["rk_class"] == "cve" and e["port"] == "443")
    check("merge: sessions add up", e["sessions"] == 505)
    check("merge: entries are the entry sources", entries == {"E", "J"})


def test_grade():
    rows = walk.grade(ROWS, max_hops=5, now=1000)
    by = {(r["src"], r["dst"]): r for r in rows}
    check("grade: unreachable lateral edge dropped", ("x", "y") not in by)
    check("grade: hop 1 from E", by[("E", "a")]["hop"] == 1 and by[("E", "a")]["hops"] == ["E:1"])
    check("grade: b is hop 2 from E and hop 1 from J",
          sorted(by[("a", "b")]["hops"]) == ["E:2"] and by[("J", "b")]["hops"] == ["J:1"], by[("a", "b")]["hops"])
    check("grade: c has entries E and J through b",
          sorted(by[("b", "c")]["entries"]) == ["E", "J"] and sorted(by[("b", "c")]["hops"]) == ["E:3", "J:2"])
    check("grade: CVE-only reach stops at the permitted jump",
          sorted(by[("b", "c")]["dst_reach"]) == ["E", "J"] and by[("b", "d")]["dst_reach"] == []
          and by[("d", "e")]["dst_reach"] == [])
    check("grade: a foothold jump is not reach", by[("a", "f")]["dst_reach"] == [])
    check("grade: walked_at and key", by[("E", "a")]["walked_at"] == 1000 and by[("E", "a")]["_key"] == "E|a")
    check("grade: sorted by hop then rank", [r["hop"] for r in rows] == sorted(r["hop"] for r in rows))
    short = walk.grade(ROWS, max_hops=2)
    check("grade: max_hops bounds the walk", ("b", "c") in {(r["src"], r["dst"]) for r in short}
          and ("d", "e") not in {(r["src"], r["dst"]) for r in short})


def test_paths():
    graded = walk.grade(ROWS)
    rows = walk.paths(graded, max_hops=5, max_paths=100, beyond_break=1)
    texts = [r["path_text"] for r in rows]
    check("paths: worst first is the full CVE chain",
          texts[0] == "E → a → b → c" and rows[0]["full_cve"] == 1 and rows[0]["flags"] == "CCC", texts[:3])
    stop = [r for r in rows if r["path_text"] == "E → a → b → d"][0]
    check("paths: the stop names the first non-CVE jump",
          stop["cve_run"] == 2 and stop["stop_text"].startswith("b → d: permitted flow only"), stop["stop_text"])
    check("paths: one jump past the break is listed, not two",
          "E → a → b → d → e" in texts, texts)
    deeper = walk.paths(graded, max_hops=5, max_paths=100, beyond_break=0)
    check("paths: beyond_break=0 stops at the break",
          "E → a → b → d → e" not in [r["path_text"] for r in deeper])
    check("paths: each_jump has one sentence per jump and the CVEs",
          len(stop["each_jump"]) == 3 and "CVE-1" in stop["each_jump"][0])
    check("paths: no path revisits a host", all(len(set(t.split(" → "))) == len(t.split(" → ")) for t in texts))
    check("paths: sessions_min comes back as an int", isinstance(rows[0]["sessions_min"], int), type(rows[0]["sessions_min"]))
    capped = walk.paths(graded, max_paths=2)
    check("paths: the cap keeps the worst and says truncated",
          len(capped) == 2 and capped[0]["full_cve"] == 1 and all(r["truncated"] == 1 for r in capped))
    tiny = walk.paths(graded, budget=1000)
    check("paths: within budget is not truncated", all(r["truncated"] == 0 for r in tiny))


def test_view():
    graded = walk.grade(ROWS)
    rows = walk.view(graded, entry="*", host="*", top=0)
    pairs = {(r["src"], r["dst"]) for r in rows}
    check("view: everything reachable, nothing else", ("x", "y") not in pairs and ("d", "e") in pairs)
    back = [r for r in rows if r["src"] == "d" and r["dst"] == "e"][0]
    # d sits at depth 2 (J -> b -> d), so the edge out of it is hop 3.
    check("view: an edge's hop is one past its source's depth", back["hop"] == 3 and back["src_hop"] == 2, back["hop"])
    check("view: whole session counts come back as ints", isinstance(rows[0]["sessions"], int))
    ea = [r for r in rows if r["src"] == "E" and r["dst"] == "a"][0]
    check("view: every port of a jump comes back, best first", ea["ports"] == "443,8080" and ea["port"] == "443", ea["ports"])
    again = walk.view(walk.grade(ROWS), top=0)
    ea2 = [r for r in again if r["src"] == "E" and r["dst"] == "a"][0]
    check("view: re-merging graded rows keeps the port list and the session total",
          ea2["ports"] == "443,8080" and ea2["n_ports"] == 2 and ea2["sessions"] == 505, (ea2["ports"], ea2["sessions"]))
    marks = {r["dst"]: r["dst_mark"] for r in rows}
    check("view: reach marks c but not d or e", marks["c"] == "reach" and marks["d"] == "" and marks["e"] == "")
    only = walk.view(graded, entry="J", top=0)
    opairs = {(r["src"], r["dst"]) for r in only}
    check("view: entry filter re-walks from that entry",
          ("E", "a") not in opairs and ("J", "b") in opairs and [r for r in only if r["dst"] == "c"][0]["hop"] == 2)
    cve = walk.view(graded, classes=["cve"], top=0)
    cpairs = {(r["src"], r["dst"]) for r in cve}
    check("view: class filter drops the permitted jump and what only it led to",
          ("b", "d") not in cpairs and ("d", "e") not in cpairs and ("b", "c") in cpairs)
    focus = walk.view(graded, host="d", top=0)
    fpairs = {(r["src"], r["dst"]) for r in focus}
    check("view: host focus keeps ancestors, the host and descendants",
          fpairs == {("E", "a"), ("a", "b"), ("J", "b"), ("b", "d"), ("d", "e")}, fpairs)
    # From E alone: hop 1 is a; hop 2 is b over f; hop 3 is c over d, so d and
    # what only d led to, e, fall away. (With J as well, b is a hop 1 host and
    # competes with a there; the cap is per hop, not per path.)
    capped = walk.view(graded, entry="E", top=1)
    kpairs = {(r["src"], r["dst"]) for r in capped}
    check("view: top keeps the best host per hop and cascades",
          kpairs == {("E", "a"), ("a", "b"), ("b", "c")}, kpairs)
    check("view: counters say what was hidden",
          capped[0]["rk_total_hosts"] == 6 and capped[0]["rk_shown_hosts"] == 3 and capped[0]["rk_hidden_hosts"] == 3,
          (capped[0]["rk_total_hosts"], capped[0]["rk_shown_hosts"]))


def test_determinism():
    # Reversed port order + equal-rank ties + float port strings + bad numerics
    base_rows = list(ROWS) + [
        edge("E", "a", 3, port="8443", sessions=500, kind="entry", wire="CVE-2", seen=200),
        edge("E", "a", 3, port="443.0", sessions=0, kind="entry", wire="CVE-1", seen=50),
        {"src": "a", "dst": "g", "kind": "host", "rk_class": "foothold", "port": "22.0",
         "sessions": "nan", "edge_last_seen": "inf", "foot_text": "CVE-22"},
    ]
    ref_grade = walk.grade(base_rows, now=5000)
    ref_paths = walk.paths(ref_grade, now=5000)
    ref_view = walk.view(ref_grade, top=0)

    # Confirm deterministic port collapse & float normalization
    ea = [r for r in ref_grade if r["src"] == "E" and r["dst"] == "a"][0]
    check("determinism: float port 443.0 collapses into 443",
          ea["n_ports"] == 3 and "443.0" not in ea["ports"], ea["ports"])
    check("determinism: equal-rank tie picks fresher/busier port 8443 first",
          ea["port"] == "8443" and ea["ports"].startswith("8443,"), (ea["port"], ea["ports"]))
    ag = [r for r in ref_grade if r["src"] == "a" and r["dst"] == "g"][0]
    check("determinism: rk_class fallback and non-finite sanitisation",
          ag["rk_rank"] == 2 and ag["rk_class"] == "foothold" and ag["sessions"] == 0
          and ag["edge_last_seen"] == 0 and ag["port"] == "22", ag)

    rng = random.Random(42)
    same_grade = same_paths = same_view = True
    for _ in range(12):
        shuffled = list(base_rows)
        rng.shuffle(shuffled)
        g = walk.grade(shuffled, now=5000)
        p = walk.paths(g, now=5000)
        v = walk.view(g, top=0)
        if g != ref_grade:
            same_grade = False
        if p != ref_paths:
            same_paths = False
        if v != ref_view:
            same_view = False
    check("determinism: grade identical across 12 random input orders", same_grade)
    check("determinism: paths identical across 12 random input orders", same_paths)
    check("determinism: view identical across 12 random input orders", same_view)


def test_entry_filtering():
    # Raw rows (no pre-computed 'entries' column) must still walk multi-hop from entry="E"
    raw_e = walk.view(ROWS, entry="E", top=0)
    raw_pairs = {(r["src"], r["dst"]) for r in raw_e}
    check("entry: raw ungraded rows walk all hops from selected entry",
          raw_pairs == {("E", "a"), ("a", "b"), ("b", "c"), ("b", "d"), ("d", "e"), ("a", "f")}, raw_pairs)

    # Whitespace around src/dst and entry value
    spaced = [dict(r, src="  %s " % r["src"], dst=" %s  " % r["dst"]) for r in walk.grade(ROWS)]
    sp_e = walk.view(spaced, entry="  E  ", top=0)
    check("entry: whitespace trimmed consistently on rows and filter",
          {(r["src"], r["dst"]) for r in sp_e} == raw_pairs)

    # Filtering by a host name (not an entry) or unknown entry returns empty cleanly
    check("entry: non-entry host name returns empty", walk.view(walk.grade(ROWS), entry="a", top=0) == [])
    check("entry: unknown entry returns empty", walk.view(walk.grade(ROWS), entry="192.0.2.0/24", top=0) == [])

    # View max_hops tighter than grade max_hops bounds both links and rk_total_hosts
    graded = walk.grade(ROWS, max_hops=5)
    v2 = walk.view(graded, entry="E", max_hops=2, top=0)
    v2_pairs = {(r["src"], r["dst"]) for r in v2}
    check("entry: view max_hops bounds edges and total_hosts consistently",
          v2_pairs == {("E", "a"), ("a", "b"), ("a", "f")}
          and v2[0]["rk_total_hosts"] == 3 and v2[0]["rk_shown_hosts"] == 3
          and v2[0]["rk_hidden_hosts"] == 0,
          (v2_pairs, v2[0]["rk_total_hosts"] if v2 else None))

    # Edges pointing back into an entry point are never emitted in grade, paths, or view
    with_entry_dst = list(ROWS) + [edge("a", "E", 3, sessions=99), edge("E", "J", 3, kind="entry", sessions=99)]
    g_ed = walk.grade(with_entry_dst)
    v_ed = walk.view(with_entry_dst, top=0)
    p_ed = walk.paths(g_ed)
    check("entry: entry points never appear as destinations",
          all(r["dst"] not in ("E", "J") for r in g_ed)
          and all(r["dst"] not in ("E", "J") for r in v_ed)
          and all("E" not in r["hosts"] and "J" not in r["hosts"] for r in p_ed))


def test_cycles_and_links():
    # 1. Pure cycle back-edge: E -> a -> b -> a, plus unrelated branch a -> c -> d
    cyc_rows = [
        edge("E", "a", 3, kind="entry", sessions=100),
        edge("a", "b", 3, sessions=80),
        edge("b", "a", 3, sessions=70),  # dominated back-edge (a dominates b)
        edge("a", "c", 3, sessions=60),
        edge("c", "d", 3, sessions=50),
    ]
    g_cyc = walk.grade(cyc_rows, now=2000)
    # grade keeps raw observed flow for the jump inventory
    check("cycles: grade retains observed b->a flow", any(r["src"] == "b" and r["dst"] == "a" for r in g_cyc))
    # view prunes dominated back-edge so no phantom hop-3 copy of a appears
    v_cyc = walk.view(g_cyc, top=0)
    vpairs = {(r["src"], r["dst"]) for r in v_cyc}
    check("cycles: view drops dominated back-edge b->a",
          ("b", "a") not in vpairs and vpairs == {("E", "a"), ("a", "b"), ("a", "c"), ("c", "d")}, vpairs)
    check("cycles: unfiltered view counts stay exact after back-edge pruning",
          v_cyc[0]["rk_total_edges"] == 4 and v_cyc[0]["rk_shown_edges"] == 4 and v_cyc[0]["rk_hidden_edges"] == 0)

    # Host focus on b must NOT pull unrelated branch a -> c -> d via b -> a
    v_focus_b = walk.view(g_cyc, host="b", top=0)
    fb_pairs = {(r["src"], r["dst"]) for r in v_focus_b}
    check("cycles: host focus on b does not drag in unrelated a->c->d",
          fb_pairs == {("E", "a"), ("a", "b")}, fb_pairs)

    # 2. Non-dominated back-edge: E -> a (permitted), E -> x -> b -> a (all CVE)
    alt_rows = [
        edge("E", "a", 0, kind="entry", sessions=100),
        edge("E", "x", 3, kind="entry", sessions=90),
        edge("x", "b", 3, sessions=80),
        edge("b", "a", 3, sessions=70),  # a does NOT dominate b!
    ]
    g_alt = walk.grade(alt_rows, now=2000)
    v_alt_all = walk.view(g_alt, top=0)
    ba_all = [r for r in v_alt_all if r["src"] == "b" and r["dst"] == "a"]
    check("cycles: non-dominated alternate path b->a preserved in all-classes view",
          len(ba_all) == 1 and ba_all[0]["dst_mark"] == "reach" and ba_all[0]["hop_relation"] == "shorter"
          and ba_all[0]["dst_hop"] == 1 and ba_all[0]["hop"] == 3, ba_all)
    v_alt_cve = walk.view(g_alt, classes="cve", top=0)
    ba_cve = [r for r in v_alt_cve if r["src"] == "b" and r["dst"] == "a"]
    check("cycles: alternate path becomes forward hop 3 under classes=cve",
          len(ba_cve) == 1 and ba_cve[0]["hop"] == 3 and ba_cve[0]["dst_hop"] == 3
          and ba_cve[0]["hop_relation"] == "forward", ba_cve)

    # 3. Connectivity invariant: every non-entry src has an incoming edge at its src_hop
    graded = walk.grade(ROWS)
    v_full = walk.view(graded, top=0)
    arrivals = {(r["dst"], r["hop"]) for r in v_full}
    connected = all((r["src"], r["src_hop"]) in arrivals for r in v_full if r["src_kind"] == "host")
    check("links: every host source has an incoming link at its src_hop", connected)
    ab = [r for r in v_full if r["src"] == "a" and r["dst"] == "b"][0]
    check("links: same-hop cross-entry edge reports dst_hop and hop_relation=lateral",
          ab["src_hop"] == 1 and ab["hop"] == 2 and ab["dst_hop"] == 1 and ab["hop_relation"] == "lateral", ab)


def test_host_focus_and_wildcards():
    # Bypass edge a -> x must be excluded when focusing on target in E -> a -> target -> x
    bypass_rows = [
        edge("E", "a", 3, kind="entry", sessions=100),
        edge("a", "target", 3, sessions=50),
        edge("target", "x", 3, sessions=40),
        edge("a", "x", 3, sessions=200),  # bypasses target
        edge("E", "web-01", 3, kind="entry", sessions=90),
        edge("web-01", "app-01", 3, sessions=70),
        edge("E", "web-02", 2, kind="entry", sessions=60),
        edge("web-02", "app-02", 3, sessions=50),
    ]
    g = walk.grade(bypass_rows)
    vf = walk.view(g, host="target", top=0)
    check("focus: bypass edge a->x excluded from host=target",
          {(r["src"], r["dst"]) for r in vf} == {("E", "a"), ("a", "target"), ("target", "x")},
          {(r["src"], r["dst"]) for r in vf})
    check("focus: dst_focus and src_focus mark focused host",
          all((r["dst_focus"] == (1 if r["dst"] == "target" else 0))
              and (r["src_focus"] == (1 if r["src"] == "target" else 0)) for r in vf))

    check("host matching: literal spans are case insensitive and cannot overlap",
          walk._match_host_pattern("Db.22", "dB.*2") and
          not walk._match_host_pattern("aaa", "aa*aa") and
          not walk._match_host_pattern("a" * 100, "*a" * 30 + "*z*"))
    # Wildcard matching
    vw = walk.view(g, host="web*", top=0)
    check("focus: wildcard host=web* keeps chains through web-01 and web-02 only",
          {(r["src"], r["dst"]) for r in vw} == {("E", "web-01"), ("web-01", "app-01"),
                                                  ("E", "web-02"), ("web-02", "app-02")},
          {(r["src"], r["dst"]) for r in vw})

    # Focused host pinned under top cap even when lower-ranked than ancestors at same hop!
    pin_rows = [
        edge("E", "a1", 3, kind="entry", sessions=500),
        edge("a1", "b1", 3, sessions=400),
        edge("a1", "b2", 3, sessions=300),
        edge("b1", "db-01", 0, sessions=10),
        edge("b2", "db-01", 0, sessions=10),
        edge("a1", "db-01", 0, sessions=5),  # db-01 shares hop 2 with b1, b2 and has lower rank
        edge("db-01", "vault", 3, sessions=20),
    ]
    vp = walk.view(walk.grade(pin_rows), host="db-01", top=1)
    vp_hosts = {r["dst"] for r in vp}
    check("focus: top=1 pins focused host db-01 over higher-ranked same-hop ancestors",
          "db-01" in vp_hosts and "vault" in vp_hosts and "b1" not in vp_hosts and "b2" not in vp_hosts,
          vp_hosts)

    # Wildcard focus under top cap prunes orphaned ancestors of dropped focus hosts:
    # gw1 and gw2 share hop 1 (<=2); db-1, db-2, db-3 share hop 2 -> top=2 drops db-3
    # (the only focus child of gw2), so gw2 must be pruned as an orphan.
    orphan_rows = [
        edge("E", "gw1", 3, kind="entry", sessions=200),
        edge("E", "gw2", 3, kind="entry", sessions=100),
        edge("gw1", "db-1", 3, sessions=300),
        edge("gw1", "db-2", 3, sessions=200),
        edge("gw2", "db-3", 0, sessions=10),
    ]
    vo = walk.view(walk.grade(orphan_rows), host="db*", top=2)
    vo_pairs = {(r["src"], r["dst"]) for r in vo}
    check("focus: orphaned ancestor gw2 pruned after its only focus child db-3 is capped out",
          vo_pairs == {("E", "gw1"), ("gw1", "db-1"), ("gw1", "db-2")}, vo_pairs)


def test_cap_semantics_and_counts():
    # Regression for simultaneous multi-hop cap bug:
    # Hop 1: b (rank 3) beats a (rank 2).
    # Hop 2: c (rank 3, ONLY child of doomed a) must NOT evict d (rank 2, child of surviving b)!
    cap_rows = [
        edge("E", "a", 2, kind="entry", sessions=10),
        edge("E", "b", 3, kind="entry", sessions=100),
        edge("a", "c", 3, sessions=500),
        edge("b", "d", 2, sessions=50),
    ]
    vc = walk.view(walk.grade(cap_rows), top=1)
    vc_pairs = {(r["src"], r["dst"]) for r in vc}
    check("cap: doomed hop-2 host c does not evict surviving host d under top=1",
          vc_pairs == {("E", "b"), ("b", "d")}, vc_pairs)

    # Deeper back-edge cannot inflate a hop-1 host's best_in score under top=1
    inflate_rows = [
        edge("E", "h1", 0, kind="entry", sessions=10),   # weak entry edge
        edge("E", "h2", 2, kind="entry", sessions=100),  # stronger entry edge
        edge("h2", "h1", 3, sessions=999),               # lateral rank-3 into h1
    ]
    vi = walk.view(walk.grade(inflate_rows), top=1)
    check("cap: lateral/deeper edge cannot inflate hop-1 score of h1 over h2",
          {(r["src"], r["dst"]) for r in vi} == {("E", "h2")}, {(r["src"], r["dst"]) for r in vi})

    # Exact count identities across filters & caps
    graded = walk.grade(ROWS)
    # 1. Unfiltered uncapped on raw ROWS (which includes unreachable x->y)
    raw_all = walk.view(ROWS, top=0)
    r0 = raw_all[0]
    check("counts: unreachable raw edges do not inflate total or hidden counts",
          r0["rk_total_hosts"] == 6 and r0["rk_matched_hosts"] == 6 and r0["rk_shown_hosts"] == 6
          and r0["rk_hidden_hosts"] == 0 and r0["rk_filtered_hosts"] == 0 and r0["rk_capped_hosts"] == 0
          and r0["rk_capped"] == 0 and r0["rk_hidden_edges"] == 0, r0)

    # 2. Class-filtered, uncapped (top=25 does not hit cap)
    cf = walk.view(graded, entry="E", classes="cve", top=25)[0]
    check("counts: class filter without cap reports filtered=3, capped=0, rk_capped=0",
          cf["rk_total_hosts"] == 6 and cf["rk_matched_hosts"] == 3 and cf["rk_shown_hosts"] == 3
          and cf["rk_filtered_hosts"] == 3 and cf["rk_capped_hosts"] == 0 and cf["rk_hidden_hosts"] == 3
          and cf["rk_capped"] == 0, cf)

    # 3. Class-filtered AND capped
    cfc = walk.view(graded, entry="E", classes="cve,foothold", top=1)[0]
    check("counts: filter + cap accounting identity holds",
          cfc["rk_total_hosts"] == 6 and cfc["rk_matched_hosts"] == 4 and cfc["rk_shown_hosts"] == 3
          and cfc["rk_filtered_hosts"] == 2 and cfc["rk_capped_hosts"] == 1 and cfc["rk_hidden_hosts"] == 3
          and cfc["rk_capped"] == 1
          and cfc["rk_filtered_hosts"] + cfc["rk_capped_hosts"] == cfc["rk_hidden_hosts"], cfc)

    # 4. Paths fanout truncation flag & visited neighbors not consuming fanout slots
    fan_rows = [
        edge("E", "a", 3, kind="entry", sessions=100),
        edge("a", "b1", 3, sessions=90),
        edge("a", "b2", 3, sessions=80),
        edge("a", "b3", 3, sessions=70),
    ]
    pf = walk.paths(walk.grade(fan_rows), fanout=2)
    check("paths: fanout cap marks truncated=1",
          all(r["truncated"] == 1 for r in pf) and not any(r["last_host"] == "b3" for r in pf), pf)

    # Already-visited back-neighbor (higher sessions!) must not consume a fanout slot
    back_fan = [
        edge("E", "a", 3, kind="entry", sessions=100),
        edge("a", "b", 3, sessions=90),
        edge("b", "a", 3, sessions=9999),  # visited already when at b
        edge("b", "c", 3, sessions=10),
    ]
    pbf = walk.paths(walk.grade(back_fan), fanout=1)
    check("paths: already-visited neighbor does not consume fanout slot",
          any(r["path_text"] == "E → a → b → c" for r in pbf) and all(r["truncated"] == 0 for r in pbf), pbf)


def test_freshness_metadata():
    g = walk.grade(ROWS, now=1700000000)
    v = walk.view(g, top=0)
    check("freshness: view preserves walked_at and edge_last_seen bounds",
          v[0]["walked_at"] == 1700000000 and v[0]["rk_walked_at"] == 1700000000
          and v[0]["rk_min_walked_at"] == 1700000000 and v[0]["rk_mixed_walked_at"] == 0
          and v[0]["rk_latest_seen"] == 100 and v[0]["rk_oldest_seen"] == 100, v[0])

    # Mixed walked_at across collection rows is surfaced explicitly
    mixed = [dict(r) for r in g]
    mixed[0]["walked_at"] = 1699990000
    mixed[0]["edge_last_seen"] = 250
    vm = walk.view(mixed, top=0)
    check("freshness: mixed walked_at flagged and latest/oldest seen accurate",
          vm[0]["rk_walked_at"] == 1700000000 and vm[0]["rk_min_walked_at"] == 1699990000
          and vm[0]["rk_mixed_walked_at"] == 1 and vm[0]["rk_latest_seen"] == 250
          and vm[0]["rk_oldest_seen"] == 100, vm[0])


def test_input_validation():
    graded = walk.grade(ROWS)
    check_raises("validate: unknown class string raises ValueError", ValueError,
                 lambda: walk.view(graded, classes="cve,bogus"))
    check_raises("validate: unknown class alongside all raises ValueError", ValueError,
                 lambda: walk.view(graded, classes=["all", "typo"]))
    check_raises("validate: negative top raises ValueError", ValueError,
                 lambda: walk.view(graded, top=-1))
    check_raises("validate: non-integer top raises ValueError", ValueError,
                 lambda: walk.view(graded, top="abc"))
    check_raises("validate: max_hops=0 raises ValueError", ValueError,
                 lambda: walk.grade(ROWS, max_hops=0))
    check_raises("validate: max_hops=11 raises ValueError", ValueError,
                 lambda: walk.view(graded, max_hops=11))
    check_raises("validate: boolean max_hops raises ValueError", ValueError,
                 lambda: walk.grade(ROWS, max_hops=True))
    check_raises("validate: paths max_paths=0 raises ValueError", ValueError,
                 lambda: walk.paths(graded, max_paths=0))
    check_raises("validate: paths fanout=0 raises ValueError", ValueError,
                 lambda: walk.paths(graded, fanout=0))
    check_raises("validate: paths budget=0 raises ValueError", ValueError,
                 lambda: walk.paths(graded, budget=0))
    check_raises("validate: control char in host raises ValueError", ValueError,
                 lambda: walk.view(graded, host="a\nb"))
    check_raises("validate: control char in entry raises ValueError", ValueError,
                 lambda: walk.view(graded, entry="E\x00"))

    # Valid class spellings
    check("validate: classes='all' and '*' and '' mean unfiltered",
          walk.parse_classes("all") is None and walk.parse_classes("*") is None and walk.parse_classes("") is None)
    check("validate: mixed case classes normalised",
          walk.parse_classes(" CVE , Foothold ") == frozenset({"cve", "foothold"}))


def test_walk_command():
    def run_cmd(chunks, **opts):
        cmd = walk_cmd.RiskabilityWalkCommand()
        errors = []
        cmd.error_exit = lambda exc, msg=None: errors.append((exc, msg))
        for k, v in opts.items():
            setattr(cmd, k, v)
        out = []
        for idx, chunk in enumerate(chunks):
            cmd._finished = (idx == len(chunks) - 1)
            out.extend(list(cmd.transform(chunk)))
        return out, errors

    # Multi-chunk grade matches single-pass grade (splitting E->a ports across chunks!)
    c1 = ROWS[:1] + ROWS[2:5]
    c2 = ROWS[1:2] + ROWS[5:]
    g_out, g_err = run_cmd([c1, c2], mode="grade", max_hops=5)
    g_ref = walk.grade(ROWS, max_hops=5)
    for r in g_out:
        r["walked_at"] = 0
    for r in g_ref:
        r["walked_at"] = 0
    check("cmd: multi-chunk grade matches walk.grade", not g_err and g_out == g_ref, (g_err, len(g_out), len(g_ref)))

    # Multi-chunk grade (compact=true) matches walk.grade(compact=True)
    gc_out, gc_err = run_cmd([c1, c2], mode="grade", max_hops=5, compact="true")
    gc_ref = walk.grade(ROWS, max_hops=5, compact=True)
    for r in gc_out:
        r["walked_at"] = 0
    for r in gc_ref:
        r["walked_at"] = 0
    check("cmd: multi-chunk compact grade matches walk.grade(compact=True)",
          not gc_err and gc_out == gc_ref, (gc_err, len(gc_out), len(gc_ref)))

    # Multi-chunk view matches walk.view
    graded = walk.grade(ROWS, now=1234)
    v_out, v_err = run_cmd([graded[:3], graded[3:]], mode="view", entry="E", host="*", top=1, classes="all")
    v_ref = walk.view(graded, entry="E", host="*", top=1, classes=None)
    check("cmd: multi-chunk view matches walk.view", not v_err and v_out == v_ref, v_err)

    # Multi-chunk paths matches walk.paths
    p_out, p_err = run_cmd([graded[:4], graded[4:]], mode="paths", max_hops=5, max_paths=50, beyond_break=1, fanout=8, budget=10000)
    p_ref = walk.paths(graded, max_hops=5, max_paths=50, beyond_break=1, fanout=8, budget=10000)
    for r in p_out:
        r["walked_at"] = 0
    for r in p_ref:
        r["walked_at"] = 0
    check("cmd: multi-chunk paths matches walk.paths", not p_err and p_out == p_ref, p_err)

    # Invalid mode, classes, and compact flag fail loudly
    _, err_mode = run_cmd([graded], mode="bogus")
    check("cmd: invalid mode calls error_exit", len(err_mode) == 1)
    _, err_cls = run_cmd([graded], mode="view", classes="cve,nope")
    check("cmd: invalid classes calls error_exit", len(err_cls) == 1)
    check_raises("cmd: invalid compact rejected by Boolean validator", ValueError,
                 lambda: run_cmd([ROWS], mode="grade", compact="maybe"))

    # Empty input returns empty without error
    e_out, e_err = run_cmd([[]], mode="view", entry="*", host="*", top=25, classes="cve")
    check("cmd: empty input produces no rows and no error", e_out == [] and not e_err)


def test_compact_mode():
    full = walk.grade(ROWS, max_hops=5, now=7777, compact=False)
    comp = walk.grade(ROWS, max_hops=5, now=7777, compact=True)
    omitted = ("entries", "hops", "dst_reach", "src_reach")
    required = (
        "_key", "src", "dst", "kind", "rk_rank", "rk_class", "port", "protocol",
        "ports", "sessions", "n_ports", "edge_last_seen", "wire_text", "foot_text",
        "hop", "walked_at",
    )
    check("compact: omits per-entry arrays and closure fields",
          all(k not in r for r in comp for k in omitted))
    check("compact: retains all scalar fields required by view, paths, listeners, and UI",
          all(k in r for r in comp for k in required))
    stripped = [{k: v for k, v in r.items() if k not in omitted} for r in full]
    check("compact: exact same rows, scalar values, and ordering as full grade", comp == stripped)

    # Downstream equivalence: view and paths produce bit-for-bit identical output
    for ent in ("*", "E", "J"):
        for cls in (None, "cve", "cve,foothold"):
            for host in ("*", "d", "b"):
                for top in (0, 1, 25):
                    vf = walk.view(full, entry=ent, host=host, top=top, classes=cls, max_hops=5)
                    vc = walk.view(comp, entry=ent, host=host, top=top, classes=cls, max_hops=5)
                    if vf != vc:
                        check("compact: view equivalence", False, (ent, cls, host, top))
                        return
    check("compact: view output identical to full grade across entry/class/host/top combinations", True)

    pf = walk.paths(full, max_hops=5, max_paths=100, beyond_break=1, fanout=8, now=7777)
    pc = walk.paths(comp, max_hops=5, max_paths=100, beyond_break=1, fanout=8, now=7777)
    check("compact: paths output identical to full grade", pf == pc)

    # String boolean spellings and validation
    check("compact: accepts truthy/falsy string spellings",
          walk.grade(ROWS, now=7777, compact="true") == comp
          and walk.grade(ROWS, now=7777, compact="1") == comp
          and walk.grade(ROWS, now=7777, compact="false") == full
          and walk.grade(ROWS, now=7777, compact="0") == full)
    check_raises("compact: invalid boolean string raises ValueError", ValueError,
                 lambda: walk.grade(ROWS, compact="sometimes"))
    check_raises("compact: out-of-range int raises ValueError", ValueError,
                 lambda: walk.grade(ROWS, compact=2))


def test_equivalence_and_boundaries():
    # Naive reference oracle for _paths_graph to verify exact top-k ordering and
    # truncation flags (including node names containing spaces).
    def ref_paths(edges, entries, max_hops, max_paths, beyond_break, fanout, budget, now):
        out = walk.adjacency(edges)
        ranked = walk._ranked(edges, out)
        found = []
        expansions = 0
        truncated = False

        def extend(pnodes, pedges, breaks_after, run_so_far, min_sess):
            nonlocal expansions, truncated
            if len(pedges) >= max_hops:
                return
            if breaks_after is not None and breaks_after >= beyond_break:
                return
            node = pnodes[-1]
            followed = 0
            for nxt in ranked.get(node, ()):
                if nxt in entries or nxt in pnodes:
                    continue
                if followed >= fanout:
                    truncated = True
                    break
                if expansions >= budget:
                    truncated = True
                    return
                followed += 1
                expansions += 1
                e = edges[(node, nxt)]
                is_cve = e["rk_class"] == "cve"
                if breaks_after is not None:
                    na, nr = breaks_after + 1, run_so_far
                elif not is_cve:
                    na, nr = 0, run_so_far
                else:
                    na, nr = None, run_so_far + 1
                nn = pnodes + [nxt]
                ne = pedges + [e]
                jumps = len(ne)
                full = 1 if nr == jumps else 0
                smin = e["sessions"] if min_sess is None else min(min_sess, e["sessions"])
                text = walk.ARROW.join(nn)
                found.append(((-full, -jumps, -nr, -smin, text), nn, ne, nr, full, smin, text))
                extend(nn, ne, na, nr, smin)

        for e in sorted(entries):
            extend([e], [], None, 0, None)
        cut = truncated or len(found) > max_paths
        sel = heapq.nsmallest(max_paths, found, key=lambda x: x[0]) if len(found) > max_paths else sorted(found, key=lambda x: x[0])
        rows_out = []
        for _, nodes, pedges, run, full, smin, text in sel:
            each = [walk._jump_text(e) for e in pedges]
            rows_out.append({
                "_key": hashlib.sha1(text.encode("utf-8")).hexdigest()[:24],
                "path_text": text, "entry": nodes[0], "last_host": nodes[-1], "hosts": nodes[1:],
                "jumps": len(pedges), "flags": "".join(walk.LETTER[e["rk_class"]] for e in pedges),
                "cve_run": run, "full_cve": full, "stop_text": "" if full else each[run],
                "each_jump": each, "sessions_min": walk._tidy(smin), "walked_at": now,
                "truncated": 1 if cut else 0,
            })
        return rows_out

    rng = random.Random(2026)
    all_match = True
    for trial in range(16):
        with_spaces = (trial % 4 == 0)
        n_entries = rng.randint(1, 4)
        n_hosts = rng.randint(6, 16)
        es = [("E %d" if with_spaces else "E%d") % i for i in range(n_entries)]
        hs = [("h %d" if (with_spaces and i % 3 == 0) else "h%d") % i for i in range(n_hosts)]
        rows = []
        for e in es:
            for h in rng.sample(hs, rng.randint(1, min(4, n_hosts))):
                rows.append(edge(e, h, rng.choice([0, 1, 2, 3]), kind="entry", sessions=rng.choice([10, 50, 50])))
        for _ in range(rng.randint(12, 45)):
            u = rng.choice(hs)
            v = rng.choice(hs + es)
            if u != v:
                rows.append(edge(u, v, rng.choice([0, 1, 2, 3]), sessions=rng.choice([10, 50, 50])))
        edges, entries = walk.merge_edges(rows)
        for mp in (2, 15):
            for fo in (2, 6):
                for bud in (5, 40, 2000):
                    got = walk._paths_graph(edges, entries, max_hops=4, max_paths=mp, beyond_break=1, fanout=fo, budget=bud, now=500)
                    exp = ref_paths(edges, entries, max_hops=4, max_paths=mp, beyond_break=1, fanout=fo, budget=bud, now=500)
                    if got != exp:
                        all_match = False
                        break
    check("equiv: bounded top-k paths matches full-enumeration oracle across 16 random graphs (incl. spaces & cycles)", all_match)

    # Exact boundary checks for truncated flag:
    # Chain E -> a -> b -> c has exactly 3 simple paths (E->a, E->a->b, E->a->b->c).
    chain = [
        edge("E", "a", 3, kind="entry", sessions=100),
        edge("a", "b", 3, sessions=90),
        edge("b", "c", 3, sessions=80),
    ]
    g_chain = walk.grade(chain, now=100)
    p_exact_bud = walk.paths(g_chain, max_paths=10, budget=3, now=100)
    p_short_bud = walk.paths(g_chain, max_paths=10, budget=2, now=100)
    p_exact_mp = walk.paths(g_chain, max_paths=3, budget=100, now=100)
    p_short_mp = walk.paths(g_chain, max_paths=2, budget=100, now=100)
    check("boundary: exact budget==total_paths is not truncated",
          len(p_exact_bud) == 3 and all(r["truncated"] == 0 for r in p_exact_bud))
    check("boundary: budget<total_paths stops early and marks truncated=1",
          len(p_short_bud) == 2 and all(r["truncated"] == 1 for r in p_short_bud))
    check("boundary: exact max_paths==total_paths is not truncated",
          len(p_exact_mp) == 3 and all(r["truncated"] == 0 for r in p_exact_mp))
    check("boundary: max_paths<total_paths marks truncated=1",
          len(p_short_mp) == 2 and all(r["truncated"] == 1 for r in p_short_mp))


def test_dense_cycles_and_large_estate():
    # 1. Dense 40-node clique (1,561 edges) with deep max_hops & budget cap:
    # must stay bounded in memory and time and mark truncated=1 accurately.
    clique = [edge("E0", "c00", 3, kind="entry", sessions=1000)]
    for i in range(40):
        for j in range(40):
            if i != j:
                clique.append(edge("c%02d" % i, "c%02d" % j, 3, sessions=500 - j))
    c_edges, c_entries = walk.merge_edges(clique)
    tracemalloc.start()
    t0 = time.monotonic()
    cp = walk._paths_graph(c_edges, c_entries, max_hops=8, max_paths=200, beyond_break=1, fanout=40, budget=25000, now=9000)
    dt_clique = time.monotonic() - t0
    _, peak_clique = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    check("dense clique: bounded top-k paths finishes fast under budget=25k",
          dt_clique < 1.5 and len(cp) == 200 and all(r["truncated"] == 1 for r in cp),
          "%.3fs, len=%d" % (dt_clique, len(cp)))
    check("dense clique: bounded memory stays well under 10 MiB (no 25k string buffer)",
          peak_clique < 10 * 1024 * 1024, "%.2f MiB" % (peak_clique / 1048576.0))
    check("dense clique: all kept paths are simple 8-hop full CVE chains",
          all(r["jumps"] == 8 and r["full_cve"] == 1 and len(set(r["hosts"])) == 8 for r in cp))

    # 2. Many entries (200) with small budget (50) aborts promptly and marks truncated=1
    many_entries = [edge("E%03d" % i, "h%03d" % i, 3, kind="entry", sessions=100) for i in range(200)]
    me_edges, me_entries = walk.merge_edges(many_entries)
    me_p = walk._paths_graph(me_edges, me_entries, max_hops=5, max_paths=500, budget=50, now=9000)
    check("many entries: small budget aborts across entries and marks truncated=1",
          len(me_p) == 50 and all(r["truncated"] == 1 for r in me_p), len(me_p))

    # 3. Multi-entry 2,000-host estate (40 entries, ~10k edges, cycles)
    rng = random.Random(77)
    entries = ["10.0.%d.0/24" % i for i in range(40)]
    hosts = ["srv-%04d" % i for i in range(2000)]
    t1, t2, t3 = hosts[:200], hosts[200:700], hosts[700:]
    estate = []
    for e in entries:
        for h in rng.sample(t1, 10):
            estate.append(edge(e, h, rng.choice([3, 2, 0]), kind="entry", sessions=rng.randint(10, 1000)))
    for i, u in enumerate(hosts):
        pool = t2 if i < 200 else t3
        for v in rng.sample(pool, 4):
            if u != v:
                estate.append(edge(u, v, rng.choice([3, 2, 1, 0]), sessions=rng.randint(5, 500)))
        if i % 15 == 0 and i >= 200:
            estate.append(edge(u, rng.choice(t1), 3, sessions=25))

    t0 = time.monotonic()
    g_cmp = walk.grade(estate, max_hops=5, now=9000, compact=True)
    g_full = walk.grade(estate, max_hops=5, now=9000, compact=False)
    v_cmp = walk.view(g_cmp, entry="*", top=25, classes="cve", max_hops=5)
    v_full = walk.view(g_full, entry="*", top=25, classes="cve", max_hops=5)
    v_focus = walk.view(g_cmp, host="srv-001*", top=25, classes="all", max_hops=5)
    p_cmp = walk.paths(g_cmp, max_hops=5, max_paths=500, beyond_break=1, fanout=8, budget=50000, now=9000)
    dt_estate = time.monotonic() - t0
    check("large estate: 40-entry 2,000-host compact+full+views+paths finishes under 4s",
          dt_estate < 4.0, "%.3fs" % dt_estate)
    check("large estate: compact view matches full view identically", v_cmp == v_full and len(v_cmp) > 0)
    check("large estate: wildcard focus view stays capped and consistent",
          len(v_focus) > 0 and v_focus[0]["rk_shown_hosts"] <= v_focus[0]["rk_matched_hosts"])
    check("large estate: paths bounded at <= 500", 0 < len(p_cmp) <= 500)


def test_scalability_smoke():
    # Layered 1,000-host graph with ~2,500 edges including cross-edges & back-edges
    big = []
    for i in range(100):
        big.append(edge("E0", "h1_%03d" % i, 3 if i < 30 else 0, kind="entry", sessions=1000 - i, seen=5000 + i))
    for i in range(100):
        for j in range(3):
            dst = "h2_%03d" % ((i * 3 + j) % 300)
            big.append(edge("h1_%03d" % i, dst, 3 if (i + j) % 3 == 0 else 2, sessions=500 - j, seen=5100 + i))
    for i in range(300):
        for j in range(2):
            dst = "h3_%03d" % ((i * 2 + j) % 600)
            big.append(edge("h2_%03d" % i, dst, 3 if i % 4 == 0 else 0, sessions=200 - j, seen=5200 + i))
        # Add some back-edges
        if i % 10 == 0:
            big.append(edge("h2_%03d" % i, "h1_%03d" % (i % 100), 3, sessions=50, seen=5300))

    t0 = time.monotonic()
    g = walk.grade(big, max_hops=5, now=9000)
    p = walk.paths(g, max_hops=5, max_paths=200, beyond_break=1, fanout=8, budget=50000, now=9000)
    p2 = walk.paths(g, max_hops=5, max_paths=200, beyond_break=1, fanout=100, budget=50000, now=9000)
    v = walk.view(g, entry="E0", top=25, classes="all", max_hops=5)
    elapsed = time.monotonic() - t0

    by_hop = {}
    for r in v:
        by_hop.setdefault(r["dst_hop"], set()).add(r["dst"])
    check("scale: 1,000-host graph grade+paths+view finishes well under 2s", elapsed < 2.0, "%.3fs" % elapsed)
    check("scale: every hop capped to <= 25 hosts", all(len(hs) <= 25 for hs in by_hop.values()),
          {h: len(hs) for h, hs in by_hop.items()})
    check("scale: view counters consistent",
          v[0]["rk_total_hosts"] == 1000 and v[0]["rk_shown_hosts"] == sum(len(hs) for hs in by_hop.values())
          and v[0]["rk_hidden_hosts"] == 1000 - v[0]["rk_shown_hosts"] and v[0]["rk_capped"] == 1,
          (v[0]["rk_total_hosts"], v[0]["rk_shown_hosts"], v[0]["rk_hidden_hosts"]))
    check("scale: paths under fanout=8 reports truncated=1",
          0 < len(p) <= 200 and all(r["truncated"] == 1 for r in p), len(p))
    check("scale: paths under fanout=100 caps at max_paths=200 and reports truncated=1",
          len(p2) == 200 and all(r["truncated"] == 1 for r in p2), len(p2))


if __name__ == "__main__":
    for fn in (
        test_merge,
        test_grade,
        test_paths,
        test_view,
        test_determinism,
        test_entry_filtering,
        test_cycles_and_links,
        test_host_focus_and_wildcards,
        test_cap_semantics_and_counts,
        test_freshness_metadata,
        test_input_validation,
        test_walk_command,
        test_compact_mode,
        test_equivalence_and_boundaries,
        test_dense_cycles_and_large_estate,
        test_scalability_smoke,
    ):
        print(fn.__name__)
        fn()
    if FAILURES:
        print("\n%d failing" % len(FAILURES))
        sys.exit(1)
    print("\nAll checks passed.")
