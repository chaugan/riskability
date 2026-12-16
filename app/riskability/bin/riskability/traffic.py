"""Plan replayable firewall summaries. Epoch intervals are half-open UTC hours.

An indexed marker proves visibility, a separate receipt proves the dispatch
completed without warnings. Both are required. No local paths, sticky member,
destructive checkpoint updates or scheduler exactly-once assumptions.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from . import firewall

HOUR = 3600
DAY = 24 * HOUR
WINDOWS = (1, 3, 7, 14, 30, 60, 90)
MAX_BATCH = 48
TOKEN = re.compile(r"[0-9a-f]{32}")
INDEX = re.compile(r"[a-z0-9][a-z0-9_-]{0,79}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def config_id(config):
    # A change in the event definition invalidates history. Changes to entry
    # networks or retention do not change the underlying observations.
    source = [2, config['summary_index'], firewall.edges_definition(config)]
    return hashlib.sha256(json.dumps(source).encode()).hexdigest()[:32]


def fingerprint(config):
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()[:32]


def hour(now):
    return int(now) // HOUR * HOUR


@dataclass(frozen=True)
class Revision:
    slot: int
    batch: str
    started: int
    rows: int
    sessions: int

    @property
    def key(self):
        return self.batch + 'x' + str(self.slot)


def select(markers, receipts, start, end):
    """Choose one successful revision per hour, including zero-event hours."""
    valid = {}
    for row in markers:
        slot, batch = int(row['rkslot']), row['rkbatch']
        ack = receipts.get(batch)
        if not ack or not start <= slot < end or slot % HOUR:
            continue
        if not int(ack['begin']) <= slot < int(ack['end']):
            continue
        require(TOKEN.fullmatch(batch), 'Invalid summary batch')
        rev = Revision(slot, batch, int(ack['started']), int(row['rkrows']), int(row['rktotal']))
        require(0 <= rev.rows <= rev.sessions, 'Invalid summary counts')
        if slot not in valid or (rev.started, batch) > (valid[slot].started, valid[slot].batch):
            valid[slot] = rev
    return valid


def gap(valid, start, end, size):
    """Most recent contiguous missing interval, bounded independently of window."""
    require(1 <= size <= MAX_BATCH, 'Invalid repair batch')
    stop = end
    while stop > start and stop-HOUR in valid:
        stop -= HOUR
    if stop == start:
        return None
    begin = stop-HOUR
    while begin > max(start, stop-size*HOUR) and begin-HOUR not in valid:
        begin -= HOUR
    return begin, stop


def hourly(config, summaries_only=False):
    """Add an hourly key to the same validated reduction used by the UI."""
    require(firewall.configured(config), 'A configured firewall source is required')
    source = firewall.edges_definition(config)
    by = ' BY src_ip, dest_ip, port, protocol'
    require(source.count(by) == 1, 'Unexpected firewall grouping')
    if config['mode'] == 'datamodel':
        # Reuse acceleration and include the unsummarized tail. The cheaper
        # summaries-only pass is used for coverage telemetry, never as proof
        # that a quiet hour is complete.
        head, sep, tail = source.partition(' | rename ')
        require(sep and ' BY ' in head, 'Unexpected data model grouping')
        if not summaries_only:
            head = head.replace('summariesonly=true', 'summariesonly=false', 1)
        source = '| ' + head + ', _time span=1h' + sep + tail
        source = source.replace(' | stats sum(sessions)', ' | eval rkslot=tonumber(_time) | stats sum(sessions)', 1)
    else:
        source = source.replace(' | stats count AS sessions',
                                ' | eval rkslot=floor(_time/3600)*3600 | stats count AS sessions', 1)
    return source.replace(by, by + ', rkslot') + ', rkslot'


def summary_index(config):
    name = config['summary_index']
    require(INDEX.fullmatch(name) and name != config.get('index'), 'Use a separate literal summary index')
    return name


def capture_search(config, begin, end, batch):
    require(TOKEN.fullmatch(batch) and hour(begin) == begin and hour(end) == end and
            0 < end-begin <= MAX_BATCH*HOUR, 'Invalid capture interval')
    # Only the small calendar is a subsearch. An explicit marker distinguishes
    # a real empty hour from a missing hour. Replays always get fresh IDs.
    return hourly(config) + f'''
| eval rkkind="flow"
| append [| makeresults | eval rkslot=mvrange({begin},{end},3600), rkkind="calendar"
  | mvexpand rkslot | fields rkslot rkkind]
| appendpipe [stats count(eval(rkkind=="flow")) AS rkrows sum(sessions) AS rktotal BY rkslot
  | eval rkkind="marker", rktotal=coalesce(rktotal,0)]
| where rkkind!="calendar"
| eval _time=rkslot, rkbatch="{batch}", rkrev=rkbatch."x".tostring(rkslot), rkfeed="{config_id(config)}"
| rename src_ip AS rksrc dest_ip AS rkdst protocol AS rkproto port AS rkport sessions AS rkcount edge_first_seen AS rkfirst edge_last_seen AS rklast
| fields _time rkfeed rkbatch rkrev rkslot rkkind rkrows rktotal rksrc rkdst rkproto rkport rkcount rkfirst rklast
| fields - _raw
| collect index={summary_index(config)} output_format=hec run_in_preview=false
| stats count AS dispatched'''


def marker_search(config):
    return (f'search index={summary_index(config)} rkfeed="{config_id(config)}" rkkind="marker" '
            '| stats max(rkrows) AS rkrows max(rktotal) AS rktotal BY rkslot rkbatch')


def merge_search(config, selected):
    """Deduplicate index delivery within a revision before summing across hours.

    Carry per-hour audit rows through the final reduction so even a partial
    indexer response with a valid marker cannot publish a smaller snapshot.
    """
    revisions = sorted(r.key for r in selected.values() if r.rows)
    require(revisions and all(re.fullmatch(r'[0-9a-f]{32}x[0-9]+', r) for r in revisions),
            'Invalid revisions')
    ids = ','.join(revisions)
    return f'''search index={summary_index(config)} rkfeed="{config_id(config)}" rkkind="flow" rkrev IN ({ids})
| stats max(rkcount) AS sessions min(rkfirst) AS edge_first_seen max(rklast) AS edge_last_seen BY rkrev rksrc rkdst rkport rkproto
| eval rktype="data"
| appendpipe [stats count AS rows sum(sessions) AS sessions BY rkrev
  | eval rktype="audit", rksrc=rkrev, rkdst="-", rkport=0, rkproto="-"]
| stats sum(sessions) AS sessions min(edge_first_seen) AS edge_first_seen max(edge_last_seen) AS edge_last_seen max(rows) AS rows BY rktype rksrc rkdst rkport rkproto
| rename rksrc AS src_ip rkdst AS dest_ip rkport AS port rkproto AS protocol'''


def verified_rows(rows, selected):
    expected = {r.key: (r.rows, r.sessions) for r in selected.values() if r.rows}
    sessions = 0
    for row in rows:
        if row.get('rktype') == 'audit':
            require(expected.pop(row['src_ip'], None) == (int(row['rows']), int(row['sessions'])),
                    'Incomplete or inconsistent hourly summary')
        else:
            require(row.get('rktype') == 'data', 'Unknown summary row')
            sessions += int(row['sessions'])
            yield row
    require(not expected and sessions == sum(r.sessions for r in selected.values()),
            'Summary rows missing or duplicated. Previous generation retained.')


def coverage(full, accelerated):
    """Avoid claiming completeness if the model has no matching observations."""
    return dict(model_events=full, summarized_events=accelerated,
                coverage='quiet' if not full and not accelerated else
                'aligned' if full == accelerated else 'lagging' if accelerated < full else 'changed')


def entry_lookup(config):
    """Match once per active source IP without an eventstats CIDR broadcast."""
    import ipaddress
    from functools import lru_cache
    from .route import normalise_address

    networks = {}
    names = set()
    for cidr, name, pressure in firewall.parse_entries(config['entry_points']):
        names.add(name)
        network = ipaddress.ip_network(cidr)
        table = networks.setdefault((network.version, int(network.netmask)), {})
        key = int(network.network_address)
        table[key] = (cidr, pressure == 'constant' or table.get(key, (None, False))[1])
    constant = any(heavy for table in networks.values() for _, heavy in table.values())
    common = dict(entry_points_configured=int(bool(networks)), entry_constant_declared=int(constant),
                  entry_names_text=', '.join(sorted(names)))

    @lru_cache(maxsize=32768)
    def lookup(source):
        value = normalise_address(source)
        hits = []
        if value:
            ip = ipaddress.ip_address(value)
            for (version, mask), entries in networks.items():
                if ip.version == version:
                    match = entries.get(int(ip) & mask)
                    if match:
                        hits.append(match)
        return dict(common, from_entry=int(bool(hits)), entry_text=' '.join(sorted(h[0] for h in hits)),
                    entry_pressure='constant' if any(h[1] for h in hits) else 'occasional' if hits else 'none')
    return lookup
