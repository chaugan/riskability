"""Bounded summaries of observed permissions. No IP or path leaves the check."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import struct
import time
import uuid
import zlib
from array import array
from collections import Counter
from functools import lru_cache

from .route import normalise_address

BLOCK = 128 * 1024
MAX_PACKED = 128 * 1024 * 1024
MAX_BLOCKS = 8192
MAX_NODES = 500_000
MAX_EDGES = 5_000_000
MAX_IDENTITIES = 500_000
MAX_HOPS = 16
MAX_WORK = 20_000_000
MAX_STATES = 150_000
FIELDS = 'src_ip dest_ip port protocol sessions edge_first_seen edge_last_seen'.split()
# Addresses use IPv4-mapped representation. Each class keeps its own last
# observation so a recent unrelated service cannot refresh an older CVE match.
PAIR = struct.Struct('!16s16sIII')
MAPPED = b'\x00' * 10 + b'\xff\xff'


@lru_cache(maxsize=65536)
def address(value):
    canonical = normalise_address(value)
    if not canonical:
        return None
    ip = ipaddress.ip_address(canonical)
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return None
    return MAPPED + ip.packed if ip.version == 4 else ip.packed


def network(value):
    try:
        net = ipaddress.ip_network(value, strict=True)
        if net.prefixlen and '%' not in value:
            prefix = MAPPED if net.version == 4 else b''
            return prefix + net.network_address.packed, prefix + net.broadcast_address.packed
    except ValueError:
        pass
    raise ValueError('Enter an IP or a network CIDR with its host bits cleared. /0 is unsupported.')


class Writer:
    """Small independently compressed documents and a required final manifest."""
    def __init__(self, kind, stamp=None, partitions=1):
        self.partitions = partitions
        self.kind = kind
        self.stamp = int(stamp or time.time())
        self.generation = uuid.uuid4().hex
        self.buf = bytearray()
        self.blocks = self.size = self.count = 0
        self.digest = hashlib.sha256()

    def add(self, data):
        if len(data) > BLOCK:
            raise ValueError('Oversize observation')
        if len(self.buf) + len(data) > BLOCK:
            yield self.flush()
        self.buf.extend(data)
        self.count += 1

    def flush(self):
        blob = base64.b64encode(zlib.compress(self.buf, 3)).decode('ascii')
        self.buf.clear()
        self.size += len(blob)
        self.blocks += 1
        if self.size > self.partitions * MAX_PACKED or self.blocks > self.partitions * MAX_BLOCKS:
            raise ValueError('Traffic snapshot exceeds the storage budget. Narrow the configured feed.')
        self.digest.update(blob.encode('ascii'))
        return self.row(self.blocks, blob)

    def row(self, seq, payload):
        return dict(_key=str(seq), part=seq, generation=self.generation,
                    packed_at=self.stamp, lane=self.kind, payload=payload)

    def finish(self, **meta):
        if self.buf:
            yield self.flush()
        yield self.row(0, json.dumps(dict(meta, blocks=self.blocks, records=self.count,
                                         checksum=self.digest.hexdigest(), version=1)))


class Reader:
    def __init__(self, kind):
        self.kind = kind
        self.parts = {}
        self.tag = None
        self.size = 0

    def add(self, row):
        seq = int(row['part'])
        blob = row['payload']
        tag = (row['generation'], int(row['packed_at']))
        self.size += len(blob)
        if (row['lane'] != self.kind or not tag[0] or tag != (self.tag or tag)
                or seq in self.parts or not 0 <= seq <= MAX_BLOCKS
                or len(blob) > 2 * BLOCK or self.size > MAX_PACKED + BLOCK):
            raise ValueError('Mixed, duplicate or oversized traffic snapshot')
        self.parts[seq] = blob
        self.tag = tag

    def verify(self, now):
        if 0 not in self.parts:
            raise ValueError('No complete traffic snapshot. Check the scheduled collection jobs.')
        self.stamp = self.tag[1]
        if now - self.stamp > 7200 or self.stamp > now + 60:
            raise ValueError('Traffic snapshot is stale. Check the hourly collection jobs.')
        meta = json.loads(self.parts[0])
        digest = hashlib.sha256()
        for seq in range(1, len(self.parts)):
            digest.update(self.parts.get(seq, '').encode('ascii'))
        if (meta['version'] != 1 or meta['blocks'] != len(self.parts)-1
                or digest.hexdigest() != meta['checksum']):
            raise ValueError('Incomplete traffic snapshot. Retry after collection finishes.')
        self.meta = meta

    def read(self):
        for seq in range(1, len(self.parts)):
            yield from decode(self.kind, self.parts[seq])


def decode(kind, payload):
    decoder = zlib.decompressobj()
    block = decoder.decompress(base64.b64decode(payload, validate=True), BLOCK+1)
    if not decoder.eof or decoder.unused_data or len(block) > BLOCK:
        raise ValueError('Invalid compressed observation block')
    if kind == 'traffic':
        for line in block.splitlines():
            yield dict(zip(FIELDS, json.loads(line)))
    else:
        yield from PAIR.iter_unpack(block)


def pack(writer, rows):
    for row in rows:
        values = [row.get(k) or '' for k in FIELDS]
        if any(len(str(v)) > 256 for v in values):
            raise ValueError('Invalid traffic field length')
        yield from writer.add((json.dumps(values, separators=(',', ':'))+'\n').encode())


class Projection:
    """Resolve destination evidence at collection time, with no NIC bridging."""
    def __init__(self):
        self.owners = {}
        self.bindings = {}

    def add(self, row):
        if str(row.get('incomplete')) == '1':
            raise ValueError('Listener correlation incomplete. Check the eventstats memory limit.')
        host = row.get('hostname')
        ip = address(row.get('address'))
        if row.get('addr_first_seen'):
            if ip:
                self.owners[ip] = ((host, float(row['addr_first_seen']), float(row['addr_last_seen']))
                                   if host and ip not in self.owners and int(row['claimants']) == 1
                                   and float(row.get('max_gap') or 0) <= float(row['grace']) else None)
        elif row.get('bind_scope') in ('specific', 'wildcard'):
            bind = row['address'] if row['bind_scope'] == 'wildcard' else ip
            if bind:
                key = (host, int(float(row['port'])), row['protocol'].lower(), bind)
                data = (row.get('purl'), bool(int(row.get('has_cve') or 0)))
                self.bindings[key] = data if data[0] and self.bindings.get(key, data) == data else None
        if len(self.bindings) + len(self.owners) > MAX_IDENTITIES:
            raise ValueError('Listener and address budget exceeded')

    def grade(self, dest, port, proto, seen):
        owner = self.owners.get(dest)
        if not owner or not owner[1] <= seen <= owner[2]:
            return 0
        key = (owner[0], port, proto)
        specific = self.bindings.get(key+(dest,), ())
        wildcard = self.bindings.get(key+('0.0.0.0' if dest.startswith(MAPPED) else '::',), ())
        if specific is None or wildcard is None or (specific and wildcard and specific != wildcard):
            return 0
        match = specific or wildcard
        return 1 + int(match[1]) if match else 0

    def build(self, reader, partitions=1):
        out = Writer('pairs', reader.stamp, partitions)
        pairs = {}
        skipped = 0
        for row in reader.read():
            src, dst = address(row['src_ip']), address(row['dest_ip'])
            seen = float(row['edge_last_seen'] or 0)
            port = int(float(row['port'] or 0))
            if (not src or not dst or src == dst or not 1 <= port <= 65535 or
                    not 0 < seen <= reader.meta.get('end', reader.stamp)+1 or not float(row['sessions'] or 0) > 0):
                skipped += 1
                continue
            grade = self.grade(dst, port, row['protocol'].lower(), seen)
            times = pairs.setdefault((src, dst), [0, 0, 0])
            times[grade] = max(times[grade], int(seen))
            # Bounded coalescing. A pair spanning blocks remains equivalent
            # because each observation is monotone and targets are distinct.
            if len(pairs) == 32768:
                yield from self.emit(out, pairs)
        yield from self.emit(out, pairs)
        yield from out.finish(skipped=skipped, observations=reader.meta['records'])

    @staticmethod
    def emit(out, pairs):
        for (src, dst), times in pairs.items():
            yield from out.add(PAIR.pack(src, dst, *times))
        pairs.clear()


def destination(records, target, begin, end, *, owners=None, entry=None, grace=0,
                seconds=30):
    """Direct observations into a terminal CIDR. No graph or address list leaves the check."""
    right = network(target)
    target_v4 = ':' not in target
    if (entry is None) == (owners is None):
        raise ValueError('Choose a host or configured entry network as the source.')
    windows = {}
    if entry is not None:
        left = network(entry)
        if (':' not in entry) != target_v4:
            raise ValueError('Choose an entry and destination with the same address family.')
        if left[0] <= right[1] and right[0] <= left[1]:
            raise ValueError('Choose non-overlapping entry and destination networks.')
    else:
        # The newest unknown, attributed and CVE observations may fall in
        # different ownership intervals. Check each timestamp independently.
        for i, row in enumerate(owners):
            if i >= 1024:
                raise ValueError('Too many addresses on the source host to verify ownership.')
            ip = address(row.get('address'))
            if not ip:
                continue
            windows[ip] = ((float(row.get('addr_first_seen') or 0), float(row.get('addr_last_seen') or 0))
                           if ip not in windows and float(row.get('claimants') or 0) == 1
                           and float(row.get('max_gap') or 0) <= grace else None)
        if not any(w and 0 < w[0] <= w[1] and w[0] <= end and w[1] >= begin for w in windows.values()):
            raise ValueError('No verified source address in this traffic window. Check host address history.')

    deadline = time.monotonic() + seconds
    hits = {}
    latest = 0
    for i, (src, dst, unknown, known, cve) in enumerate(records):
        if i >= MAX_EDGES or (not i % 16384 and time.monotonic() > deadline):
            raise ValueError('Destination check exceeded the snapshot budget. No partial result was applied.')
        if src == dst or not right[0] <= dst <= right[1] or dst.startswith(MAPPED) != target_v4:
            continue
        first, last = begin, end
        if entry is not None:
            if not left[0] <= src <= left[1] or src.startswith(MAPPED) != target_v4:
                continue
        else:
            window = windows.get(src)
            if not window or window[0] <= 0 or dst in windows:
                continue
            first, last = max(first, window[0]), min(last, window[1])
        for grade, seen in enumerate((unknown, known, cve)):
            if seen and first <= seen <= last:
                latest = max(latest, seen)
                hits[dst] = max(hits.get(dst, 0), grade)
                if len(hits) > MAX_NODES:
                    raise ValueError('Too many destination addresses. Choose a smaller subnet.')
    grades = Counter(hits.values())
    return dict(observed=len(hits), exposed=grades[2], unattributed=grades[0], latest=latest)


def check(records, source, target, hops=10, minimum=0, days=30, now=None,
          work_limit=MAX_WORK, state_limit=MAX_STATES, seconds=30):
    """Minimum qualifying distance per address. Boundary nodes are terminal.

    For unrestricted and all-CVE checks, one label per vertex suffices. For
    minimum N, keep simple prefixes until the minimum is met. A repeated node
    may never contribute a second CVE. Budget exhaustion is always explicit.
    """
    left, right = network(source), network(target)
    if left[0] <= right[1] and right[0] <= left[1]:
        raise ValueError('Choose non-overlapping source and destination networks.')
    if not (1 <= hops <= MAX_HOPS and -1 <= minimum <= hops and 1 <= days <= 90):
        raise ValueError('Use 1–16 hops, a feasible CVE minimum and 1–90 days.')
    deadline = time.monotonic() + seconds
    earliest = (now or time.time()) - days*86400
    ids, graph, roots, goals = {}, {}, set(), set()
    gaps = edges = qualified = latest = work = 0
    partial = ''
    for i, (src, dst, unknown, known, cve) in enumerate(records):
        if i >= MAX_EDGES or len(ids) >= MAX_NODES or (not i % 16384 and time.monotonic() > deadline):
            partial = 'input budget'
            break
        seen = max(unknown, known, cve)
        if seen < earliest or not seen:
            continue
        latest = max(latest, seen)
        edges += 1
        gaps += bool(unknown and unknown >= earliest)
        marked = int(bool(cve and cve >= earliest))
        qualified += marked
        a = ids.setdefault(src, len(ids))
        b = ids.setdefault(dst, len(ids))
        if left[0] <= src <= left[1]:
            roots.add(a)
        if right[0] <= dst <= right[1]:
            goals.add(b)
        if (minimum == -1 and not marked or left[0] <= dst <= left[1] or right[0] <= src <= right[1]):
            continue
        if a not in graph:
            graph[a] = array('I')
        graph[a].append(2*b+marked)
    del ids
    counts = Counter()
    found = set()
    if minimum > 0 and len(roots) > state_limit:
        partial = 'source state budget'
    elif minimum <= 0:
        frontier = roots
        visited = set(roots)
        for depth in range(1, hops+1):
            following = set()
            for a in frontier:
                for link in graph.get(a, ()):
                    work += 1
                    if work > work_limit or (not work % 8192 and time.monotonic() > deadline):
                        partial = 'work budget'
                        break
                    b = link >> 1
                    if b in visited:
                        continue
                    visited.add(b)
                    if b in goals:
                        counts[depth] += 1
                    else:
                        following.add(b)
                if partial:
                    break
            frontier = following
            if partial or not frontier:
                break
    else:
        # First solve the relaxed problem (walks) by retaining only the
        # highest score at each vertex and depth. Its minimum distance is a
        # lower bound for simple paths. Keep one cycle-free witness whenever
        # possible. A witness meeting the bound certifies the exact answer.
        # Only unresolved targets need the more expensive simple-path pass.
        candidates = set()
        ambiguous = set()
        best = dict.fromkeys(roots, 0)
        frontier = {a: (0, ()) for a in roots}
        for depth in range(1, hops+1):
            following = {}
            certified = set()
            for a, (score, history) in frontier.items():
                extended = None if history is None else history+(a,)
                for link in graph.get(a, ()):
                    work += 1
                    if work > work_limit or (not work % 8192 and time.monotonic() > deadline):
                        partial = 'work budget'
                        break
                    b = link >> 1
                    n = min(minimum, score+(link & 1))
                    if depth + minimum - n > hops:
                        continue
                    simple = extended is not None and b not in extended
                    if b in goals:
                        if n == minimum and b not in found:
                            if simple:
                                certified.add(b)
                            else:
                                candidates.add(b)
                        continue
                    if n <= best.get(b, -1):
                        continue
                    prev = following.get(b)
                    if prev is None or n > prev[0] or (n == prev[0] and simple and prev[1] is None):
                        following[b] = (n, extended if simple else None)
                    if len(following) > state_limit:
                        partial = 'state budget'
                        break
                if partial:
                    break
            # A later simple witness cannot certify a shorter ambiguous walk.
            new = certified - ambiguous
            if new:
                counts[depth] += len(new)
                found.update(new)
            candidates.difference_update(found)
            ambiguous.update(candidates)
            if partial or not following or len(found) == len(goals):
                break
            best.update((node, value[0]) for node, value in following.items())
            frontier = following
        del best, frontier, following
        if candidates and not partial:
            # Reverse lower bounds prune dead branches before retaining prefixes.
            reverse = {}
            for a, links in graph.items():
                for link in links:
                    b = link >> 1
                    if b not in reverse:
                        reverse[b] = array('I')
                    reverse[b].append(a)
            distance = dict.fromkeys(candidates, 0)
            layer = candidates
            for d in range(1, hops+1):
                layer = {a for b in layer for a in reverse.get(b, ()) if a not in distance}
                distance.update(dict.fromkeys(layer, d))
                if not layer:
                    break
            del reverse
            frontier = {(a, ()): 0 for a in roots if a in distance}
            for depth in range(1, hops+1):
                following = {}
                for (a, past), score in frontier.items():
                    for link in graph.get(a, ()):
                        work += 1
                        if work > work_limit or (not work % 8192 and time.monotonic() > deadline):
                            partial = 'work budget'
                            break
                        b = link >> 1
                        n = min(minimum, score+(link & 1))
                        if b in past or depth + max(distance.get(b, hops+1), minimum-n) > hops:
                            continue
                        if b in candidates:
                            if n == minimum and b not in found:
                                counts[depth] += 1
                                found.add(b)
                            continue
                        key = (b, past+(a,))
                        following[key] = max(n, following.get(key, 0))
                        if len(following) > state_limit:
                            partial = 'state budget'
                            break
                    if partial:
                        break
                frontier = following
                if partial or not frontier or candidates.issubset(found):
                    break
    return dict(sources=len(roots), destinations=len(goals), matched=sum(counts.values()),
                histogram=json.dumps(counts, sort_keys=True), partial=partial, edges=edges,
                missing=gaps, marked=qualified, latest=latest, work=work)
