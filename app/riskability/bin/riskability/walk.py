"""Walk the observed-jump graph: hops from each entry point, the CVE-only reach,
every path worth listing, and the trimmed view a dashboard can draw.

Stdlib only and Splunk free, like ``route`` and ``escalate``: the walk has to
be exercised on a laptop under ``tools/test_walk.py``, because the graph it
walks exists only on a search head that has onboarded firewall logs, and a
walk that can only be tested there is a walk nobody tests.

WHY THIS IS PYTHON AND NOT SPL

The first version of the routes page walked the graph in the dashboard search
with one ``eventstats values()`` per hop and an ``mvfind`` per edge row. That
is edges times hosts per hop, five times over, on every page load. It worked
on fifteen hosts and would take minutes on five thousand, and ``values()`` is
capped by limits.conf at a size a large estate exceeds silently. A breadth
first search over the same edges is linear and finishes in milliseconds. The
graph is small by the standards of a search head; it was the SPL that was
expensive.

WHAT THE CLASSES MEAN

Each edge is an observed permitted flow. The SPL assigns an exposure
category to the destination listener. The historical field names are
preserved for saved searches. "cve" means network exposure, "foothold"
means conditional exposure, "unrated" means incomplete data and
"permitted" means traffic without a qualifying exposure. No class
demonstrates access, a successful exploit or a continuous session.

WHY SEVERAL PORTS COLLAPSE TO ONE EDGE

A flow from A to B on 443 and another on 8080 are two listeners and one jump.
The chart draws the jump once, with the best rank among the ports, as a summary of
exposure. Individual service grades stay on their respective ports. The port and texts on the merged
edge are the best port's (broken deterministically by sessions, recency, port
and protocol); the session count is the sum.

WHY PATHS ARE CAPPED, AND HOW

The number of simple paths in a lateral graph is exponential, and a table
with a million rows says nothing. Three caps, each deliberate:

* ``beyond_break``: after the first connection without qualifying
  exposure evidence, include at most this many further observations.
* ``fanout``: from any host, only the best ``fanout`` onward edges are
  followed, best meaning highest class then most sessions. The worst case
  goes through the best edges by construction; the long tail is still in the
  edge collection.
* ``budget``: a hard ceiling on expansions, so a pathological graph produces
  a truncated result and says so (``truncated`` on every row) rather than a
  search that never returns.

Paths come out worst first: exposure evidence at every hop before any other, then
longer before shorter, so the first rows of a capped table are the ones a
reader most needs to see.
"""
from __future__ import annotations

import hashlib
import heapq
import math
import re
import time
from collections import deque

CLASS_OF_RANK = {3: "cve", 2: "foothold", 1: "unrated", 0: "permitted"}
RANK_OF_CLASS = {v: k for k, v in CLASS_OF_RANK.items()}
VALID_CLASSES = frozenset(CLASS_OF_RANK.values())
PRIORITY = {"cve": 4, "foothold": 3, "unrated": 2, "permitted": 1}
LETTER = {"cve": "C", "foothold": "F", "unrated": "U", "permitted": "P"}
ARROW = " → "

DEFAULT_MAX_HOPS = 5
MAX_HOPS_LIMIT = 10

_WHOLE_FLOAT_RE = re.compile(r"^\d+\.0+$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_LOW_CHAR_RE = re.compile(r"[\x00-\x20]")
_MULTI_STAR_RE = re.compile(r"\*+")
_BOOL_TRUTH = {
    "1": True,
    "0": False,
    "t": True,
    "f": False,
    "true": True,
    "false": False,
    "y": True,
    "n": False,
    "yes": True,
    "no": False,
}


class _RevStr:
    """Wrapper reversing string order so Python's min-heap evicts the lexicographically largest path."""

    __slots__ = ("s",)

    def __init__(self, s):
        self.s = s

    def __lt__(self, other):
        return self.s > other.s

    def __eq__(self, other):
        return self.s == other.s


def _num(value, default=0.0):
    """Parse a finite float, returning ``default`` for missing, invalid or non-finite values."""
    try:
        if value is None or value == "":
            return default
        if isinstance(value, bool):
            return default
        f = float(value)
    except (TypeError, ValueError):
        return default
    return f if math.isfinite(f) else default


def _first(value):
    if isinstance(value, (list, tuple)):
        return value[0] if value else ""
    return value if value is not None else ""


def _listify(value):
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v is not None and v != ""]
    return [str(value)]


def _tidy(value):
    """Whole numbers come back as ints, so a session count prints as 1080 and
    not 1080.0 once Splunk has handed it over as a float."""
    try:
        if isinstance(value, bool):
            return 0
        f = float(value)
    except (TypeError, ValueError):
        return value
    if not math.isfinite(f):
        return 0
    return int(f) if f.is_integer() else f


def _norm_port(value):
    s = str(value or "").strip()
    if not s:
        return ""
    if "." in s and _WHOLE_FLOAT_RE.match(s):
        return s.split(".", 1)[0]
    return s


def _port_sort_key(port):
    if port.isdigit():
        return (0, int(port), port)
    return (1, 0, port)


def class_of(rank):
    val = _num(rank, 0.0)
    r = int(val)
    return CLASS_OF_RANK.get(max(0, min(3, r)), "permitted")


def _parse_rank(row):
    raw_rank = _first(row.get("rk_rank"))
    if raw_rank is not None and str(raw_rank).strip() != "":
        val = _num(raw_rank, None)
        if val is not None:
            return max(0, min(3, int(val)))
    raw_cls = str(_first(row.get("rk_class")) or "").strip().lower()
    if raw_cls in RANK_OF_CLASS:
        return RANK_OF_CLASS[raw_cls]
    return 0


def _validate_int(value, name, min_value=None, max_value=None):
    if isinstance(value, bool):
        raise ValueError("%s must be an integer" % name)
    if isinstance(value, int):
        iv = value
    elif isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise ValueError("%s must be an integer" % name)
        iv = int(value)
    else:
        s = str(value).strip()
        if not s:
            raise ValueError("%s must be an integer" % name)
        try:
            f = float(s)
        except ValueError as exc:
            raise ValueError("%s must be an integer" % name) from exc
        if not math.isfinite(f) or not f.is_integer():
            raise ValueError("%s must be an integer" % name)
        iv = int(f)
    if min_value is not None and iv < min_value:
        raise ValueError("%s must be >= %d" % (name, min_value))
    if max_value is not None and iv > max_value:
        raise ValueError("%s must be <= %d" % (name, max_value))
    return iv


def _validate_bool(value, name):
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if value is None:
        return False
    s = str(value).strip().lower()
    if s in _BOOL_TRUTH:
        return _BOOL_TRUTH[s]
    raise ValueError("%s must be a boolean (true/false)" % name)


def _resolve_now(now):
    if now is None:
        return int(time.time())
    val = _num(now, None)
    if val is None or val < 0:
        raise ValueError("now must be a non-negative epoch timestamp")
    return int(val)


def normalize_filter(value, name="filter", collapse_wildcards=False):
    """Normalise an entry or host filter string; empty or '*' means unfiltered."""
    raw = _first(value)
    if raw is None:
        return "*"
    text = str(raw)
    if _CTRL_CHARS_RE.search(text):
        raise ValueError("%s contains unsupported control characters" % name)
    text = text.strip()
    if not text:
        return "*"
    if collapse_wildcards:
        text = _MULTI_STAR_RE.sub("*", text)
    return text


def parse_classes(classes):
    """Validate and normalise a class filter into None (all) or a frozenset.

    Accepts None, "", "all", "*", a comma-separated string, or an iterable of
    class names. Unknown class tokens raise ValueError rather than silently
    producing an empty graph.
    """
    if classes is None:
        return None
    if isinstance(classes, str):
        raw_items = [classes]
    elif isinstance(classes, (list, tuple, set, frozenset)):
        raw_items = list(classes)
    else:
        raise ValueError("classes must be a string or iterable of class names")

    tokens = []
    for item in raw_items:
        if item is None:
            continue
        for part in str(item).split(","):
            tok = part.strip().lower()
            if tok:
                tokens.append(tok)

    if not tokens:
        return None

    bad = sorted({t for t in tokens if t not in VALID_CLASSES and t not in ("all", "*")})
    if bad:
        raise ValueError(
            "unknown jump class(es): %s (expected: %s or all)"
            % (", ".join(bad), ", ".join(sorted(VALID_CLASSES)))
        )

    if "all" in tokens or "*" in tokens:
        return None
    return frozenset(tokens)


def _match_host_pattern(hostname, pattern):
    """Match a hostname against an exact name or '*' wildcard pattern (linear time)."""
    # Match the case-insensitive host filter in the summary table. Consume
    # literal spans once. Joining wildcards with .* can backtrack repeatedly.
    hostname, pattern = hostname.lower(), pattern.lower()
    if "*" not in pattern:
        return hostname == pattern
    parts = pattern.split("*")
    start = len(parts[0])
    stop = len(hostname) - len(parts[-1])
    if start > stop or not hostname.startswith(parts[0]) or not hostname.endswith(parts[-1]):
        return False
    for literal in parts[1:-1]:
        found = hostname.find(literal, start, stop)
        if found < 0:
            return False
        start = found + len(literal)
    return True


def _is_better_port_meta(cand_meta, cur_meta):
    """Return True if candidate port metadata strictly beats current metadata deterministically."""
    c_rank, c_sess, c_seen, c_port, c_proto, c_wire, c_foot = cand_meta
    b_rank, b_sess, b_seen, b_port, b_proto, b_wire, b_foot = cur_meta
    if (c_rank, c_sess, c_seen) != (b_rank, b_sess, b_seen):
        return (c_rank, c_sess, c_seen) > (b_rank, b_sess, b_seen)
    # Non-empty port beats empty port; smaller numeric/lexicographic port wins ties.
    if bool(c_port) != bool(b_port):
        return bool(c_port)
    if c_port != b_port:
        return _port_sort_key(c_port) < _port_sort_key(b_port)
    if c_proto != b_proto:
        return c_proto < b_proto
    if bool(c_wire) != bool(b_wire):
        return bool(c_wire)
    if c_wire != b_wire:
        return c_wire < b_wire
    if bool(c_foot) != bool(b_foot):
        return bool(c_foot)
    return c_foot < b_foot


# ---------------------------------------------------------------- the graph


class EdgeAccumulator:
    """Streaming accumulator that collapses raw or graded rows into one edge per (src, dst).

    Used both by ``merge_edges`` and directly by ``RiskabilityWalkCommand`` so
    multi-chunk Splunk inputs collapse as chunks arrive rather than buffering
    every raw row and unused field in memory.
    """

    def __init__(self):
        self._edges = {}
        self._best_meta = {}
        self._port_stats = {}
        self._entries = set()
        self._max_walked_at = 0
        self._min_walked_at = 0

    def add(self, row):
        if row is None:
            return
        src = str(_first(row.get("src")) or "").strip()
        dst = str(_first(row.get("dst")) or "").strip()
        if not src or not dst or src == dst:
            return
        kind = str(_first(row.get("kind")) or "host").strip().lower()
        is_entry = kind == "entry"
        if is_entry:
            self._entries.add(src)
        rank = _parse_rank(row)
        sessions = max(0.0, _num(_first(row.get("sessions")), 0.0))
        last_seen = max(0.0, _num(_first(row.get("edge_last_seen")), 0.0))
        row_walked = int(max(0.0, _num(_first(row.get("walked_at")), 0.0)))
        if row_walked > 0:
            if row_walked > self._max_walked_at:
                self._max_walked_at = row_walked
            if self._min_walked_at == 0 or row_walked < self._min_walked_at:
                self._min_walked_at = row_walked

        port = _norm_port(_first(row.get("port")))
        proto = (str(_first(row.get("protocol")) or "tcp").strip().lower()) or "tcp"
        wire_text = str(_first(row.get("wire_text")) or "").strip()
        foot_text = str(_first(row.get("foot_text")) or "").strip()

        key = (src, dst)
        cand_meta = (rank, sessions, last_seen, port, proto, wire_text, foot_text)
        cur = self._edges.get(key)
        if cur is None:
            cur = self._edges[key] = {
                "src": src,
                "dst": dst,
                "kind": "entry" if is_entry else "host",
                "rk_rank": rank,
                "rk_class": class_of(rank),
                "port": port,
                "protocol": proto,
                "sessions": sessions,
                "n_ports": 0,
                "edge_last_seen": last_seen,
                "wire_text": wire_text,
                "foot_text": foot_text,
                "ports": [],
                "walked_at": row_walked,
            }
            self._best_meta[key] = cand_meta
            pstats = self._port_stats[key] = {}
        else:
            cur["sessions"] += sessions
            if is_entry:
                cur["kind"] = "entry"
            if last_seen > cur["edge_last_seen"]:
                cur["edge_last_seen"] = last_seen
            if row_walked > cur["walked_at"]:
                cur["walked_at"] = row_walked
            if _is_better_port_meta(cand_meta, self._best_meta[key]):
                self._best_meta[key] = cand_meta
                cur["rk_rank"] = rank
                cur["rk_class"] = class_of(rank)
                cur["port"] = port
                cur["protocol"] = proto
                cur["wire_text"] = wire_text
                cur["foot_text"] = foot_text
            pstats = self._port_stats[key]

        # A graded row (one per pair, from the collection) already lists every
        # port the pair was seen on; a raw row (one per port) names only its
        # own. Primary port carries the row's rank/sessions/recency; secondary
        # ports listed in a pre-merged ``ports`` string keep a sentinel below
        # any real sighting unless seen directly.
        if port:
            stat = (rank, sessions, last_seen)
            prev = pstats.get(port)
            if prev is None or stat > prev:
                pstats[port] = stat
        raw_ports = row.get("ports")
        if raw_ports is not None and raw_ports != "":
            for item in _listify(raw_ports):
                for p in str(item).split(","):
                    np = _norm_port(p)
                    if np and np not in pstats:
                        pstats[np] = (-1, -1.0, -1.0)

    def add_many(self, rows):
        for row in rows:
            self.add(row)

    def finish(self):
        """Return ``(edges, entries, meta)`` with deterministically ordered ports."""
        edges = {}
        entries = set(self._entries)
        for key, edge in self._edges.items():
            out_edge = dict(edge)
            if key[0] in entries:
                out_edge["kind"] = "entry"
            pstats = self._port_stats[key]
            if len(pstats) <= 1:
                ordered_ports = list(pstats)
            else:
                best_port = out_edge["port"]
                ordered_ports = sorted(
                    pstats.keys(),
                    key=lambda p: (
                        0 if p == best_port else 1,
                        -pstats[p][0],
                        -pstats[p][1],
                        -pstats[p][2],
                        _port_sort_key(p),
                    ),
                )
            out_edge["ports"] = ordered_ports
            out_edge["n_ports"] = len(ordered_ports)
            out_edge["sessions"] = _tidy(out_edge["sessions"])
            out_edge["edge_last_seen"] = _tidy(out_edge["edge_last_seen"])
            out_edge["walked_at"] = int(out_edge["walked_at"])
            edges[key] = out_edge
        meta = {
            "walked_at": self._max_walked_at,
            "min_walked_at": self._min_walked_at,
            "mixed_walked_at": 1 if (self._min_walked_at > 0 and self._min_walked_at != self._max_walked_at) else 0,
        }
        return edges, entries, meta


def merge_edges(rows):
    """Collapse rows (one per src, dst, port) into one edge per (src, dst).

    Returns (edges, entries): edges maps (src, dst) to a dict; entries is the
    set of sources that are entry points. The best rank wins (with deterministic
    tie-breaking by sessions, recency, port and protocol) and carries its port,
    protocol and texts; sessions add up; the newest sighting is kept; ports are
    ordered deterministically with the winning port first.
    """
    acc = EdgeAccumulator()
    acc.add_many(rows)
    edges, entries, _ = acc.finish()
    return edges, entries


def adjacency(edges):
    out = {}
    for (src, dst) in edges:
        out.setdefault(src, []).append(dst)
    for src in out:
        out[src].sort()
    return out


def _adjacency_unsorted(edges, forbidden_dst=None, only_class=None):
    """Build outgoing adjacency lists without sorting (for BFS where order does not affect depth)."""
    out = {}
    if forbidden_dst is None and only_class is None:
        for (src, dst) in edges:
            out.setdefault(src, []).append(dst)
    elif only_class is None:
        for (src, dst) in edges:
            if dst not in forbidden_dst:
                out.setdefault(src, []).append(dst)
    elif forbidden_dst is None:
        for (src, dst), edge in edges.items():
            if edge["rk_class"] == only_class:
                out.setdefault(src, []).append(dst)
    else:
        for (src, dst), edge in edges.items():
            if dst not in forbidden_dst and edge["rk_class"] == only_class:
                out.setdefault(src, []).append(dst)
    return out


def _bfs(out, start, max_hops, allowed=None, forbidden=None, extra_forbidden=None):
    """Depth of every node reachable from ``start`` within ``max_hops`` jumps.

    ``allowed`` is an optional predicate on (src, dst) that an edge must pass
    to be followed; ``forbidden`` and ``extra_forbidden`` are optional sets of
    nodes never to enter.
    """
    depth = {start: 0}
    queue = deque([start])
    get_adj = out.get
    if allowed is None and forbidden is None and extra_forbidden is None:
        while queue:
            node = queue.popleft()
            d = depth[node]
            if d >= max_hops:
                continue
            nd = d + 1
            for nxt in get_adj(node, ()):
                if nxt not in depth:
                    depth[nxt] = nd
                    queue.append(nxt)
    else:
        while queue:
            node = queue.popleft()
            d = depth[node]
            if d >= max_hops:
                continue
            nd = d + 1
            for nxt in get_adj(node, ()):
                if nxt in depth:
                    continue
                if forbidden is not None and nxt in forbidden:
                    continue
                if extra_forbidden is not None and nxt in extra_forbidden:
                    continue
                if allowed is not None and not allowed(node, nxt):
                    continue
                depth[nxt] = nd
                queue.append(nxt)
    return depth


def _bfs_multi(out, starts, max_hops, forbidden=None):
    """Minimum depth of every non-start node reachable from any start within ``max_hops``."""
    if not starts:
        return {}
    depth = {}
    queue = deque()
    for s in starts:
        depth[s] = 0
        queue.append(s)
    get_adj = out.get
    if forbidden is None:
        while queue:
            node = queue.popleft()
            d = depth[node]
            if d >= max_hops:
                continue
            nd = d + 1
            for nxt in get_adj(node, ()):
                if nxt not in depth:
                    depth[nxt] = nd
                    queue.append(nxt)
    else:
        while queue:
            node = queue.popleft()
            d = depth[node]
            if d >= max_hops:
                continue
            nd = d + 1
            for nxt in get_adj(node, ()):
                if nxt in depth or nxt in forbidden:
                    continue
                depth[nxt] = nd
                queue.append(nxt)
    for s in starts:
        depth.pop(s, None)
    return depth


def _ranked(edges, out):
    """Out-edges of each node, best first: highest class, then most sessions."""
    ranked = {}
    for node, nxts in out.items():
        ranked[node] = sorted(
            nxts,
            key=lambda d: (-edges[(node, d)]["rk_rank"], -edges[(node, d)]["sessions"], d),
        )
    return ranked


def _walk_reachable(edges_now, active_entries, max_hops, all_entries=None):
    """Keep only edges reachable from ``active_entries`` within ``max_hops``.

    Entry points are never entered as destinations, and other entry points (in
    ``all_entries - active_entries``) are never traversed. Uses a single
    multi-source BFS rather than one BFS per entry point.
    """
    if not active_entries or not edges_now:
        return {}, {}
    blocked = all_entries if all_entries is not None else active_entries
    out_now = _adjacency_unsorted(edges_now, forbidden_dst=blocked)
    depth = _bfs_multi(out_now, active_entries, max_hops)
    kept = {}
    for (s, d), edge in edges_now.items():
        if d in blocked:
            continue
        if s in active_entries:
            if d in depth:
                kept[(s, d)] = edge
        else:
            ds = depth.get(s)
            if ds is not None and ds < max_hops and d in depth:
                kept[(s, d)] = edge
    return kept, depth


def _compute_dominators(edges, active_entries, depth):
    """Compute exact immediate dominators from ``active_entries`` over ``edges``.

    Uses Cooper-Harvey-Kennedy iterative dominators over a virtual root above
    ``active_entries`` in reverse postorder, storing a single immediate
    dominator reference per node instead of a frozenset per node.
    """
    root = object()
    out = {}
    preds = {}
    active_list = list(active_entries)
    out[root] = active_list
    for e in active_list:
        preds[e] = [root]
    for node in depth:
        preds[node] = []
    for (s, d) in edges:
        if d in depth and (s in active_entries or s in depth):
            out.setdefault(s, []).append(d)
            preds[d].append(s)

    # Iterative DFS from root for reverse postorder (RPO).
    visited = {root}
    postorder = []
    stack = [(root, iter(out.get(root, ())))]
    while stack:
        node, it = stack[-1]
        try:
            nxt = next(it)
            if nxt not in visited:
                visited.add(nxt)
                stack.append((nxt, iter(out.get(nxt, ()))))
        except StopIteration:
            stack.pop()
            postorder.append(node)

    rpo = postorder[::-1]
    n = len(rpo)
    rpo_idx = {node: i for i, node in enumerate(rpo)}

    pred_idx = [None] * n
    pred_idx[0] = ()
    for i in range(1, n):
        node = rpo[i]
        pred_idx[i] = [rpo_idx[p] for p in preds.get(node, ()) if p in rpo_idx]

    idom = [-1] * n
    idom[0] = 0

    changed = True
    while changed:
        changed = False
        for i in range(1, n):
            new_idom = -1
            for p in pred_idx[i]:
                if idom[p] != -1:
                    if new_idom == -1:
                        new_idom = p
                    else:
                        b1 = p
                        b2 = new_idom
                        while b1 != b2:
                            while b1 > b2:
                                b1 = idom[b1]
                            while b2 > b1:
                                b2 = idom[b2]
                        new_idom = b1
            if new_idom != -1 and idom[i] != new_idom:
                idom[i] = new_idom
                changed = True

    idom_map = {rpo[i]: rpo[idom[i]] for i in range(n) if idom[i] != -1}
    return idom_map, root


def _dominates(idom_map, root, cand, node):
    """Return True if ``cand`` dominates ``node`` in the dominator tree."""
    cur = node
    while cur is not root:
        if cur == cand:
            return True
        nxt = idom_map.get(cur)
        if nxt is None or nxt is cur:
            return False
        cur = nxt
    return cand is root


def _strict_dominators(idom_map, root, node):
    """Return the set of strict dominators of ``node`` (excluding ``node`` and ``root``)."""
    res = set()
    cur = idom_map.get(node)
    while cur is not None and cur is not root:
        res.add(cur)
        nxt = idom_map.get(cur)
        if nxt is cur:
            break
        cur = nxt
    return res


def _prune_dominated_back_edges(edges, active_entries, depth):
    """Drop edges (s, d) where ``d`` strictly dominates ``s`` from ``active_entries``.

    If ``d`` dominates ``s``, every path from any active entry point to ``s``
    already passes through ``d``, so ``(s, d)`` can never be part of any simple
    route and would only create phantom hop columns or pull unrelated subgraphs
    into host focus.
    """
    has_back_candidate = any(
        (s not in active_entries) and (depth[d] < depth[s])
        for (s, d) in edges
    )
    if not has_back_candidate:
        return edges, None
    idom_map, root = _compute_dominators(edges, active_entries, depth)
    pruned = {
        (s, d): edge
        for (s, d), edge in edges.items()
        if (s in active_entries) or (depth[d] >= depth[s]) or not _dominates(idom_map, root, d, s)
    }
    return pruned, (idom_map, root)


# ---------------------------------------------------------------- grading


def _grade_graph(edges, entries, max_hops=DEFAULT_MAX_HOPS, now=None, compact=False):
    walked_at = _resolve_now(now)
    if not edges or not entries:
        return []
    out = _adjacency_unsorted(edges, forbidden_dst=entries)

    if compact:
        # Aggregate reachability only: one multi-source BFS computes the exact
        # minimum hop per reachable host without per-entry arrays or closure
        # materialization.
        min_depth = _bfs_multi(out, entries, max_hops)
        result = []
        for (src, dst), edge in edges.items():
            if dst in entries:
                continue
            if src in entries:
                hop = 1
            else:
                ds = min_depth.get(src)
                if ds is None or ds >= max_hops:
                    continue
                hop = ds + 1
            row = dict(edge)
            row["ports"] = ",".join(edge["ports"])
            row["sessions"] = _tidy(row["sessions"])
            row["edge_last_seen"] = _tidy(row["edge_last_seen"])
            row["hop"] = hop
            row["walked_at"] = walked_at
            row["_key"] = "%s|%s" % (src, dst)
            result.append(row)
        result.sort(key=lambda r: (r["hop"], -r["rk_rank"], -r["sessions"], r["src"], r["dst"]))
        return result

    cve_out = _adjacency_unsorted(edges, forbidden_dst=entries, only_class="cve")
    sorted_entries = sorted(entries)
    node_entries = {}
    node_hops = {}
    node_min_hop = {}
    node_reach = {}

    for e in sorted_entries:
        if e in out:
            dmap = _bfs(out, e, max_hops)
            for node, ds in dmap.items():
                if ds >= max_hops or node in entries:
                    continue
                hop_val = ds + 1
                el = node_entries.get(node)
                if el is None:
                    node_entries[node] = [e]
                    node_hops[node] = ["%s:%d" % (e, hop_val)]
                    node_min_hop[node] = hop_val
                else:
                    el.append(e)
                    node_hops[node].append("%s:%d" % (e, hop_val))
                    if hop_val < node_min_hop[node]:
                        node_min_hop[node] = hop_val
        if e in cve_out:
            rmap = _bfs(cve_out, e, max_hops)
            for node in rmap:
                if node in entries:
                    continue
                rl = node_reach.get(node)
                if rl is None:
                    node_reach[node] = [e]
                else:
                    rl.append(e)

    result = []
    for (src, dst), edge in edges.items():
        if dst in entries:
            continue
        if src in entries:
            row_entries = [src]
            row_hops = ["%s:1" % src]
            row_hop = 1
            row_src_reach = []
        else:
            ne = node_entries.get(src)
            if ne is None:
                continue
            row_entries = list(ne)
            row_hops = list(node_hops[src])
            row_hop = node_min_hop[src]
            sr = node_reach.get(src)
            row_src_reach = list(sr) if sr is not None else []
        dr = node_reach.get(dst)
        row_dst_reach = list(dr) if dr is not None else []

        row = dict(edge)
        row["ports"] = ",".join(edge["ports"])
        row["sessions"] = _tidy(row["sessions"])
        row["edge_last_seen"] = _tidy(row["edge_last_seen"])
        row["entries"] = row_entries
        row["hops"] = row_hops
        row["hop"] = row_hop
        row["dst_reach"] = row_dst_reach
        row["src_reach"] = row_src_reach
        row["walked_at"] = walked_at
        row["_key"] = "%s|%s" % (src, dst)
        result.append(row)
    result.sort(key=lambda r: (r["hop"], -r["rk_rank"], -r["sessions"], r["src"], r["dst"]))
    return result


def grade(rows, max_hops=DEFAULT_MAX_HOPS, now=None, compact=False):
    """Position every edge: hops from each entry, and the CVE-only reach.

    Emits one row per merged edge that some entry point reaches within
    ``max_hops``. In full mode (``compact=False``, default), multivalue per-entry
    arrays are populated on every row:

    * ``entries``: the entry points this edge is walked from
    * ``hops``: "entry:depth" per entry, depth being the hop the destination
      sits at when reached through this edge from that entry
    * ``hop``: the smallest of those depths
    * ``dst_reach`` / ``src_reach``: the entry points from which the host is
      reachable via edges with exposure evidence

    In compact mode (``compact=True``), those four per-entry arrays
    (``entries``, ``hops``, ``dst_reach``, ``src_reach``) are omitted and
    minimum ``hop`` reachability is computed via a single multi-source BFS.
    All scalar edge fields required by ``view``, ``paths``, the listener roll-up,
    and the Routes UI are retained identically.

    An edge nobody reaches is dropped, not graded: a flow between two hosts
    neither of which any entry point reaches is not a jump an outsider can
    make, however it is classed.
    """
    max_hops = _validate_int(max_hops, "max_hops", min_value=1, max_value=MAX_HOPS_LIMIT)
    compact = _validate_bool(compact, "compact")
    edges, entries = merge_edges(rows)
    return _grade_graph(edges, entries, max_hops=max_hops, now=now, compact=compact)


# ---------------------------------------------------------------- paths


def _jump_text(edge):
    src, dst, cls = edge["src"], edge["dst"], edge["rk_class"]
    head = "%s%s%s: " % (src, ARROW, dst)
    if cls == "cve":
        return head + "network exposure only · " + (edge.get("wire_text") or "open listener finding")
    if cls == "foothold":
        return head + "conditional exposure · " + (edge.get("foot_text") or "open listener finding")
    if cls == "unrated":
        return head + "incomplete CVSS evidence"
    return head + "permitted flow only · no qualifying listener evidence"


def _paths_graph(edges, entries, max_hops=DEFAULT_MAX_HOPS, max_paths=2000, beyond_break=1,
                 fanout=8, budget=200000, now=None):
    walked_at = _resolve_now(now)
    if not edges or not entries:
        return []

    # Build raw outgoing adjacency once, dropping edges targeting entry points
    # (entries are never visited as destinations).
    out_raw = {}
    all_nodes = set()
    for (src, dst), edge in edges.items():
        if dst in entries:
            continue
        out_raw.setdefault(src, []).append((dst, edge))
        all_nodes.add(src)
        all_nodes.add(dst)

    active_entries = sorted(e for e in entries if e in out_raw)
    if not active_entries:
        return []

    # Precompute stable node ordering. When every node name has only chars > ' '
    # (ord > 32, where ' ' is the first char of ARROW " → "), the lexicographic
    # order of ARROW.join(nodes) on equal-length paths is identical to the tuple
    # order of sorted node indices. Storing negated integer indices in a bounded
    # top-k min-heap avoids materialising up to ``budget`` path strings in RAM.
    sorted_nodes = sorted(all_nodes)
    use_id_order = all(_LOW_CHAR_RE.search(n) is None for n in sorted_nodes)
    node_neg_id = {n: -i for i, n in enumerate(sorted_nodes)} if use_id_order else None

    # Lazily sort and cache only the top ``neighbor_limit`` out-edges of nodes
    # that are actually expanded. Because at most ``max_hops - 2`` other
    # non-entry nodes are on the active path, ``min(fanout, budget) + max_hops``
    # always retains every edge that can be followed plus at least one extra
    # unvisited edge to detect fanout/budget truncation accurately on dense graphs.
    neighbor_limit = min(fanout, budget) + max_hops
    ranked_cache = {}

    def get_ranked(node):
        cached = ranked_cache.get(node)
        if cached is not None:
            return cached
        raw = out_raw.get(node)
        if not raw:
            ranked_cache[node] = ()
            return ()
        if len(raw) > neighbor_limit:
            picked = heapq.nsmallest(
                neighbor_limit,
                raw,
                key=lambda item: (-item[1]["rk_rank"], -item[1]["sessions"], item[0]),
            )
        else:
            picked = sorted(
                raw,
                key=lambda item: (-item[1]["rk_rank"], -item[1]["sessions"], item[0]),
            )
        if use_id_order:
            ordered = tuple(
                (dst, node_neg_id[dst], edge["rk_class"] == "cve", edge["sessions"])
                for dst, edge in picked
            )
        else:
            ordered = tuple(
                (dst, None, edge["rk_class"] == "cve", edge["sessions"])
                for dst, edge in picked
            )
        ranked_cache[node] = ordered
        return ordered

    # Bounded min-heap holding at most ``max_paths`` best summary candidates.
    # heap[0] is the worst currently retained candidate:
    #   num_key = (full, jumps, cve_run, sess_min)  -> larger is better
    #   tie_key = neg_id_tuple (or _RevStr(text))   -> larger is better
    heap = []
    expansions = 0
    truncated = False
    budget_hit = False

    path_nodes = []
    path_neg_ids = []
    in_path = set()

    def extend(node, depth, breaks_after, run_so_far, min_sess):
        nonlocal expansions, truncated, budget_hit
        followed = 0
        for nxt, nxt_neg_id, is_cve, edge_sess in get_ranked(node):
            if nxt in in_path:
                continue
            if followed >= fanout:
                truncated = True
                break
            if expansions >= budget:
                truncated = True
                budget_hit = True
                return
            followed += 1
            expansions += 1

            if breaks_after is not None:
                next_after = breaks_after + 1
                next_run = run_so_far
            elif not is_cve:
                next_after = 0
                next_run = run_so_far
            else:
                next_after = None
                next_run = run_so_far + 1

            jumps = depth + 1
            full = 1 if next_run == jumps else 0
            sess_min = edge_sess if min_sess is None else (edge_sess if edge_sess < min_sess else min_sess)
            num_key = (full, jumps, next_run, sess_min)

            if use_id_order:
                path_neg_ids.append(nxt_neg_id)
                if len(heap) < max_paths:
                    heapq.heappush(heap, (num_key, tuple(path_neg_ids)))
                else:
                    truncated = True
                    worst = heap[0]
                    if num_key > worst[0]:
                        heapq.heapreplace(heap, (num_key, tuple(path_neg_ids)))
                    elif num_key == worst[0]:
                        cand_ids = tuple(path_neg_ids)
                        if cand_ids > worst[1]:
                            heapq.heapreplace(heap, (num_key, cand_ids))
            else:
                path_nodes.append(nxt)
                if len(heap) < max_paths:
                    text = ARROW.join(path_nodes)
                    heapq.heappush(heap, (num_key, _RevStr(text), tuple(path_nodes)))
                else:
                    truncated = True
                    worst = heap[0]
                    if num_key > worst[0]:
                        text = ARROW.join(path_nodes)
                        heapq.heapreplace(heap, (num_key, _RevStr(text), tuple(path_nodes)))
                    elif num_key == worst[0]:
                        text = ARROW.join(path_nodes)
                        if text < worst[1].s:
                            heapq.heapreplace(heap, (num_key, _RevStr(text), tuple(path_nodes)))

            if jumps < max_hops and (next_after is None or next_after < beyond_break):
                in_path.add(nxt)
                extend(nxt, jumps, next_after, next_run, sess_min)
                in_path.remove(nxt)
                if budget_hit:
                    if use_id_order:
                        path_neg_ids.pop()
                    else:
                        path_nodes.pop()
                    return

            if use_id_order:
                path_neg_ids.pop()
            else:
                path_nodes.pop()

    for entry in active_entries:
        if budget_hit:
            break
        in_path.add(entry)
        if use_id_order:
            path_neg_ids.append(node_neg_id[entry])
            extend(entry, 0, None, 0, None)
            path_neg_ids.pop()
        else:
            path_nodes.append(entry)
            extend(entry, 0, None, 0, None)
            path_nodes.pop()
        in_path.remove(entry)

    if use_id_order:
        heap.sort(reverse=True)
    else:
        heap.sort(key=lambda item: (item[0], item[1]), reverse=True)

    trunc_flag = 1 if truncated else 0
    rows_out = []
    for item in heap:
        full, jumps, run, sess_min = item[0]
        if use_id_order:
            nodes = [sorted_nodes[-nid] for nid in item[1]]
            text = ARROW.join(nodes)
        else:
            text = item[1].s
            nodes = list(item[2])
        pedges = [edges[(nodes[i], nodes[i + 1])] for i in range(jumps)]
        flags = "".join(LETTER[e["rk_class"]] for e in pedges)
        each = [_jump_text(e) for e in pedges]
        stop = "" if full else each[run]
        rows_out.append({
            "_key": hashlib.sha1(text.encode("utf-8")).hexdigest()[:24],
            "path_text": text,
            "entry": nodes[0],
            "last_host": nodes[-1],
            "hosts": nodes[1:],
            "jumps": jumps,
            "flags": flags,
            "cve_run": run,
            "full_cve": full,
            "stop_text": stop,
            "each_jump": each,
            "sessions_min": _tidy(sess_min),
            "walked_at": walked_at,
            "truncated": trunc_flag,
        })
    return rows_out


def paths(rows, max_hops=DEFAULT_MAX_HOPS, max_paths=2000, beyond_break=1,
          fanout=8, budget=200000, now=None):
    """Enumerate the paths worth listing, worst first, under the caps above.

    ``rows`` are graded edge rows (``grade`` output, or the collection it was
    written to). Only edges with a class are walked; the entry points are the
    sources of kind ``entry``.
    """
    max_hops = _validate_int(max_hops, "max_hops", min_value=1, max_value=MAX_HOPS_LIMIT)
    max_paths = _validate_int(max_paths, "max_paths", min_value=1)
    beyond_break = _validate_int(beyond_break, "beyond_break", min_value=0, max_value=MAX_HOPS_LIMIT)
    fanout = _validate_int(fanout, "fanout", min_value=1)
    budget = _validate_int(budget, "budget", min_value=1)
    edges, entries = merge_edges(rows)
    return _paths_graph(
        edges, entries, max_hops=max_hops, max_paths=max_paths,
        beyond_break=beyond_break, fanout=fanout, budget=budget, now=now,
    )


# ---------------------------------------------------------------- the view


def _focus_subgraph(edges, active_entries, all_entries, focus_hosts, max_hops, dom_info=None):
    """Keep edges on ancestor or descendant chains through ``focus_hosts``.

    For each focused host ``fh``, forward descendants never step back into
    strict dominators of ``fh`` (nor into any entry point), so a cycle back to
    a mandatory ancestor cannot drag unrelated upstream branches into the
    focused host's view.
    """
    out = {}
    rev = {}
    for (s, d) in edges:
        rev.setdefault(d, []).append(s)
        if d not in all_entries:
            out.setdefault(s, []).append(d)

    idom_map, root = dom_info if dom_info is not None else (None, None)
    total_edges = len(edges)
    focus_keys = set()
    add_key = focus_keys.add
    rev_get = rev.get
    out_get = out.get
    for fh in focus_hosts:
        # Reverse BFS up to max_hops stops at active_entries so we never step
        # past an entry point or keep chains longer than max_hops into fh.
        anc = _bfs(rev, fh, max_hops)
        strict_dom = _strict_dominators(idom_map, root, fh) if idom_map is not None else None
        des = _bfs(out, fh, max_hops, forbidden=strict_dom if strict_dom else None)
        for d in anc:
            for s in rev_get(d, ()):
                if s in anc:
                    add_key((s, d))
        for s in des:
            for d in out_get(s, ()):
                if d in des:
                    add_key((s, d))
        if len(focus_keys) == total_edges:
            return dict(edges)
    return {k: edges[k] for k in focus_keys}


def _view_graph(edges, all_entries, meta, entry="*", host="*", top=25, classes=None,
                max_hops=DEFAULT_MAX_HOPS):
    max_hops = _validate_int(max_hops, "max_hops", min_value=1, max_value=MAX_HOPS_LIMIT)
    top = _validate_int(0 if (top is None or top == "") else top, "top", min_value=0)
    classes = parse_classes(classes)
    entry = normalize_filter(entry, name="entry")
    host = normalize_filter(host, name="host", collapse_wildcards=True)

    # Entry point filter: derive reachability directly from active_entries via
    # BFS rather than trusting a pre-serialised ``entries`` field on input rows.
    # This handles both full graded, compact graded, and raw rows, respects
    # max_hops, and prevents other entry points from leaking into counts or links.
    if entry == "*":
        active_entries = all_entries
    else:
        if entry not in all_entries:
            return []
        active_entries = frozenset((entry,))

    base_edges, base_depth = _walk_reachable(edges, active_entries, max_hops, all_entries=all_entries)
    if not base_edges:
        return []
    base_edges, base_dom = _prune_dominated_back_edges(base_edges, active_entries, base_depth)
    n_total_hosts = len(base_depth)
    total_edges = len(base_edges)

    if classes is not None:
        edges = {k: v for k, v in base_edges.items() if v["rk_class"] in classes}
        edges, depth = _walk_reachable(edges, active_entries, max_hops, all_entries=all_entries)
        if not edges:
            return []
        edges, dom_info = _prune_dominated_back_edges(edges, active_entries, depth)
    else:
        edges, depth, dom_info = base_edges, base_depth, base_dom

    focus_hosts = set()
    if host != "*":
        focus_hosts = {h for h in depth if _match_host_pattern(h, host)}
        if not focus_hosts:
            return []
        if dom_info is None:
            dom_info = _compute_dominators(edges, active_entries, depth)
        focus = _focus_subgraph(edges, active_entries, all_entries, focus_hosts, max_hops, dom_info=dom_info)
        edges, depth = _walk_reachable(focus, active_entries, max_hops, all_entries=all_entries)
        if not edges:
            return []
        edges, dom_info = _prune_dominated_back_edges(edges, active_entries, depth)
        focus_hosts &= depth.keys()
        if not focus_hosts:
            return []

    n_matched_hosts = len(depth)
    matched_edges = len(edges)

    # Per-hop cap, applied hop-by-hop from hop 1 outward with an immediate
    # re-walk after each hop so a host doomed by its parent being dropped at
    # hop h cannot evict a surviving host at hop h + 1. Focused hosts are
    # pinned first at their hop so filtering by host never drops the focused
    # host in favour of higher-ranked siblings or ancestors.
    if top > 0:
        capped_any = False
        for h in range(1, max_hops + 1):
            hosts_at_h = [d for d, dh in depth.items() if dh == h]
            if len(hosts_at_h) <= top:
                continue
            best_in = {}
            for (s, d), edge in edges.items():
                if depth.get(d) != h:
                    continue
                sh = 0 if s in active_entries else depth.get(s)
                if sh != h - 1:
                    continue
                cand = (edge["rk_rank"], edge["sessions"])
                cur = best_in.get(d)
                if cur is None or cand > cur:
                    best_in[d] = cand
            keep = set(
                heapq.nsmallest(
                    top,
                    hosts_at_h,
                    key=lambda d: (
                        0 if d in focus_hosts else 1,
                        -best_in.get(d, (0, 0))[0],
                        -best_in.get(d, (0, 0))[1],
                        d,
                    ),
                )
            )
            drop = {d for d in hosts_at_h if d not in keep}
            if not drop:
                continue
            capped_any = True
            edges = {k: v for k, v in edges.items() if k[0] not in drop and k[1] not in drop}
            edges, depth = _walk_reachable(edges, active_entries, max_hops, all_entries=all_entries)
            if focus_hosts:
                focus_hosts &= depth.keys()
                if not focus_hosts:
                    edges, depth = {}, {}
                    break
            if not edges:
                break

        # If host focus was active and capping dropped any hosts (e.g. under a
        # wildcard host filter), prune any ancestors that no longer lead to a
        # surviving focused host so no orphaned branches remain.
        if capped_any and focus_hosts and edges:
            dom_info = _compute_dominators(edges, active_entries, depth)
            focus = _focus_subgraph(edges, active_entries, all_entries, focus_hosts, max_hops, dom_info=dom_info)
            edges, depth = _walk_reachable(focus, active_entries, max_hops, all_entries=all_entries)
            edges, _ = _prune_dominated_back_edges(edges, active_entries, depth)
            focus_hosts &= depth.keys()

    if not edges:
        return []

    # Single multi-source BFS over CVE-only edges replaces per-entry BFS.
    cve_out = _adjacency_unsorted(edges, forbidden_dst=all_entries, only_class="cve")
    reach = _bfs_multi(cve_out, active_entries, max_hops)

    n_shown_hosts = len(depth)
    shown_edges = len(edges)
    n_hidden_hosts = max(0, n_total_hosts - n_shown_hosts)
    n_filtered_hosts = max(0, n_total_hosts - n_matched_hosts)
    n_capped_hosts = max(0, n_matched_hosts - n_shown_hosts)
    is_capped = 1 if n_capped_hosts > 0 else 0

    latest_seen = 0
    oldest_seen = 0
    for edge in edges.values():
        ts = edge["edge_last_seen"]
        if ts > 0:
            if ts > latest_seen:
                latest_seen = ts
            if oldest_seen == 0 or ts < oldest_seen:
                oldest_seen = ts
    latest_seen = _tidy(latest_seen)
    oldest_seen = _tidy(oldest_seen)
    view_walked_at = int(meta.get("walked_at", 0))
    view_min_walked_at = int(meta.get("min_walked_at", 0))
    mixed_walked_at = int(meta.get("mixed_walked_at", 0))

    result = []
    for (s, d), edge in edges.items():
        row = dict(edge)
        row["ports"] = ",".join(edge["ports"])
        row["sessions"] = _tidy(row["sessions"])
        row["edge_last_seen"] = _tidy(row["edge_last_seen"])
        row["walked_at"] = int(edge.get("walked_at", 0))
        # ``hop`` is the edge's column (one past its source's nearest hop),
        # preserved for left-to-right chart layouts. ``dst_hop`` carries the
        # destination's own nearest hop and ``hop_relation`` classifies the
        # edge ("forward", "lateral", "shorter") so a renderer can place each
        # host once without losing cross-entry or same-hop context.
        src_hop = 0 if s in active_entries else depth[s]
        edge_hop = src_hop + 1
        dst_hop = depth[d]
        if dst_hop == edge_hop:
            relation = "forward"
        elif dst_hop == src_hop:
            relation = "lateral"
        else:
            relation = "shorter"
        row["hop"] = edge_hop
        row["src_hop"] = src_hop
        row["dst_hop"] = dst_hop
        row["hop_relation"] = relation
        row["src_kind"] = "entry" if s in active_entries else "host"
        row["dst_mark"] = "reach" if d in reach else ""
        row["src_focus"] = 1 if s in focus_hosts else 0
        row["dst_focus"] = 1 if d in focus_hosts else 0
        row["rk_total_hosts"] = n_total_hosts
        row["rk_matched_hosts"] = n_matched_hosts
        row["rk_shown_hosts"] = n_shown_hosts
        row["rk_hidden_hosts"] = n_hidden_hosts
        row["rk_filtered_hosts"] = n_filtered_hosts
        row["rk_capped_hosts"] = n_capped_hosts
        row["rk_capped"] = is_capped
        row["rk_total_edges"] = total_edges
        row["rk_matched_edges"] = matched_edges
        row["rk_shown_edges"] = shown_edges
        row["rk_hidden_edges"] = max(0, total_edges - shown_edges)
        row["rk_walked_at"] = view_walked_at
        row["rk_min_walked_at"] = view_min_walked_at
        row["rk_mixed_walked_at"] = mixed_walked_at
        row["rk_latest_seen"] = latest_seen
        row["rk_oldest_seen"] = oldest_seen
        result.append(row)
    result.sort(key=lambda r: (r["hop"], -r["rk_rank"], -r["sessions"], r["src"], r["dst"]))
    return result


def view(rows, entry="*", host="*", top=25, classes=None, max_hops=DEFAULT_MAX_HOPS):
    """Trim graded (or raw) edges to what one page can draw, and re-walk them.

    * ``entry``: keep only edges reachable from this entry point ("*" for all)
    * ``classes``: keep only edges of these classes; hops are re-walked over
      what is left, so a host only reachable through a dropped class drops
      out rather than floating unattached
    * ``host``: keep only the chains through this host (exact name or ``*``
      wildcard), its ancestors' edges and its descendants', without letting a
      cycle back to a mandatory ancestor drag in unrelated branches
    * ``top``: at most this many hosts per hop, applied hop-by-hop from hop 1
      outward with immediate re-walk so doomed deeper hosts cannot evict
      surviving ones; focused hosts are pinned first at their hop

    Every row carries consistent counters (``rk_total_hosts``,
    ``rk_matched_hosts``, ``rk_shown_hosts``, ``rk_hidden_hosts``,
    ``rk_filtered_hosts``, ``rk_capped_hosts``, ``rk_capped`` and edge
    equivalents) and freshness metadata (``walked_at``, ``rk_walked_at``,
    ``rk_min_walked_at``, ``rk_mixed_walked_at``, ``rk_latest_seen``,
    ``rk_oldest_seen``).
    """
    acc = EdgeAccumulator()
    acc.add_many(rows)
    edges, all_entries, meta = acc.finish()
    return _view_graph(
        edges, all_entries, meta,
        entry=entry, host=host, top=top, classes=classes, max_hops=max_hops,
    )
