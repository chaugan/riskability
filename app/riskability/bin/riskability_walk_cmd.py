"""``riskabilitywalk`` - position every observed jump, list the paths, trim a view.

Usage in SPL::

    | `riskability_route_edges` | riskabilitywalk mode=grade
    | `riskability_route_edges` | riskabilitywalk mode=grade max_hops=5 compact=true
    | inputlookup riskability_routeedges_lookup | riskabilitywalk mode=paths max_paths=2000
    | inputlookup riskability_routeedges_lookup
      | riskabilitywalk mode=view entry="10.0.45.0/24" host="*" top=25 classes="cve,foothold"

Compact grade mode (``mode=grade compact=true``) computes aggregate minimum-hop
reachability in a single multi-source BFS and omits the per-entry multivalue
fields (``entries``, ``hops``, ``dst_reach``, ``src_reach``) from KV output.
``mode=view``, ``mode=paths``, the Routes UI, and the route-listeners roll-up
do not read those arrays (``mode=view`` derives entry reachability itself).
Tradeoff: ad-hoc SPL reading ``riskability_routeedges_lookup`` directly without
``riskabilitywalk mode=view`` will not have pre-materialized per-entry arrays.

Why this is a command and not SPL. The routes page used to walk the graph in
its own search, one eventstats per hop and an mvfind per edge, which is edges
times hosts per hop on every page load. Fine on fifteen hosts, minutes on
five thousand, and silently capped by limits.conf before that. The walk is a
breadth first search and belongs in a language that has one.

Why it accumulates across chunks. A walk needs the whole graph, and the chunked
protocol hands a command its input in pieces. Each chunk is folded straight
into an ``EdgeAccumulator`` so multi-port rows collapse and unused Splunk
fields are discarded immediately; nothing is emitted until the SDK marks the
last chunk. The walk logic itself lives in ``riskability.walk`` so it runs
under ``tools/test_walk.py`` without Splunk.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))

from splunklib.searchcommands import Configuration, EventingCommand, Option, dispatch  # noqa: E402
from splunklib.searchcommands.validators import Boolean, Integer  # noqa: E402
from riskability import walk  # noqa: E402

MODES = ("grade", "paths", "view")


@Configuration()
class RiskabilityWalkCommand(EventingCommand):
    mode = Option(require=False, default="grade",
                  doc="grade (position edges, hourly job), paths (enumerate paths, hourly job) "
                      "or view (trim for one page load).")
    max_hops = Option(require=False, default=walk.DEFAULT_MAX_HOPS,
                      validate=Integer(1, walk.MAX_HOPS_LIMIT),
                      doc="How many jumps out from an entry point the walk goes.")
    compact = Option(require=False, default=False, validate=Boolean(),
                     doc="grade: omit per-entry arrays (entries, hops, dst_reach, src_reach) and "
                         "compute aggregate minimum-hop reachability in one pass. Safe for "
                         "mode=view, mode=paths, the Routes UI, and the listener roll-up.")
    max_paths = Option(require=False, default=2000, validate=Integer(1, 100000),
                       doc="paths: at most this many paths, worst first.")
    beyond_break = Option(require=False, default=1, validate=Integer(0, walk.MAX_HOPS_LIMIT),
                          doc="paths: jumps to keep following after the first that is not CVE-enabled.")
    fanout = Option(require=False, default=8, validate=Integer(1, 1000),
                    doc="paths: onward edges followed per host, best first.")
    budget = Option(require=False, default=200000, validate=Integer(1000, 50000000),
                    doc="paths: hard ceiling on expansions; rows say truncated=1 when it was hit.")
    entry = Option(require=False, default="*", doc="view: keep edges walked from this entry point, or *.")
    host = Option(require=False, default="*", doc="view: keep the chains through this host (or * wildcard), or *.")
    top = Option(require=False, default=25, validate=Integer(0, 10000),
                 doc="view: hosts per hop at most, 0 for no cap.")
    classes = Option(require=False, default="",
                     doc="view: comma separated classes to keep (cve, foothold, unrated, permitted); empty or all keeps all.")

    def __init__(self):
        super().__init__()
        self._acc = walk.EdgeAccumulator()
        self._resolved = None

    def _resolve_options(self):
        mode = str(self.mode if self.mode is not None else "grade").strip().lower()
        if not mode:
            mode = "grade"
        if mode not in MODES:
            raise ValueError("mode must be one of %s (got %r)" % (", ".join(MODES), mode))

        max_hops = walk._validate_int(
            self.max_hops if self.max_hops is not None else walk.DEFAULT_MAX_HOPS,
            "max_hops", min_value=1, max_value=walk.MAX_HOPS_LIMIT,
        )
        opts = {"mode": mode, "max_hops": max_hops}

        if mode == "grade":
            opts["compact"] = walk._validate_bool(
                False if (self.compact is None or self.compact == "") else self.compact,
                "compact",
            )
        elif mode == "paths":
            opts["max_paths"] = walk._validate_int(
                self.max_paths if self.max_paths is not None else 2000,
                "max_paths", min_value=1, max_value=100000,
            )
            opts["beyond_break"] = walk._validate_int(
                self.beyond_break if self.beyond_break is not None else 1,
                "beyond_break", min_value=0, max_value=walk.MAX_HOPS_LIMIT,
            )
            opts["fanout"] = walk._validate_int(
                self.fanout if self.fanout is not None else 8,
                "fanout", min_value=1, max_value=1000,
            )
            opts["budget"] = walk._validate_int(
                self.budget if self.budget is not None else 200000,
                "budget", min_value=1, max_value=50000000,
            )
        elif mode == "view":
            # "all", "*" and "" all mean no class filter; a dropdown cannot
            # carry an empty value through a URL, so the page sends "all".
            # Unknown class names raise ValueError instead of silently drawing
            # an empty graph.
            opts["classes"] = walk.parse_classes(self.classes)
            opts["entry"] = walk.normalize_filter(self.entry, name="entry")
            opts["host"] = walk.normalize_filter(self.host, name="host", collapse_wildcards=True)
            opts["top"] = walk._validate_int(
                0 if (self.top is None or self.top == "") else self.top,
                "top", min_value=0, max_value=10000,
            )
        return opts

    def prepare(self):
        try:
            self._resolved = self._resolve_options()
        except ValueError as exc:
            self.error_exit(exc, "riskabilitywalk invalid options: %s" % exc)

    def transform(self, records):
        if self._resolved is None:
            try:
                self._resolved = self._resolve_options()
            except ValueError as exc:
                self.error_exit(exc, "riskabilitywalk invalid options: %s" % exc)
                return

        self._acc.add_many(records)
        if not self._finished:
            return

        opts = self._resolved
        self._resolved = None
        edges, entries, meta = self._acc.finish()
        self._acc = walk.EdgeAccumulator()
        mode = opts["mode"]

        try:
            if mode == "grade":
                out = walk._grade_graph(
                    edges, entries, max_hops=opts["max_hops"], compact=opts["compact"],
                )
            elif mode == "paths":
                out = walk._paths_graph(
                    edges, entries,
                    max_hops=opts["max_hops"],
                    max_paths=opts["max_paths"],
                    beyond_break=opts["beyond_break"],
                    fanout=opts["fanout"],
                    budget=opts["budget"],
                )
            else:
                out = walk._view_graph(
                    edges, entries, meta,
                    entry=opts["entry"],
                    host=opts["host"],
                    top=opts["top"],
                    classes=opts["classes"],
                    max_hops=opts["max_hops"],
                )
        except Exception as exc:  # the walk failing must be visible, not an empty graph
            self.error_exit(exc, "riskabilitywalk %s failed: %s" % (mode, exc))
            return

        for row in out:
            yield row


dispatch(RiskabilityWalkCommand, sys.argv, sys.stdin, sys.stdout, __name__)
