"""Immutable, paged KV publications shared by search head cluster members.

Only a small commit record makes a generation readable. Readers pin one
generation and verify each page before decoding it. A process killed during a
write can leave only unreachable blocks, collected after the read grace period.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from contextlib import contextmanager

from . import segments
from .traffic import HOUR, require

PAGE = 12  # at most ~2 MiB of Base64, below KV batch response ceilings
PARTITIONS = 8
AGE_LIMIT = 2 * HOUR
GRACE = 4 * HOUR


def one(collection, query, sort='_key:1'):
    return next(iter(collection.query(query=query, sort=sort, limit=1)), None)


def erase(collection, query):
    require(bool(query), 'Refusing unscoped deletion')
    collection.delete(query=json.dumps(query, separators=(',', ':')))


@contextmanager
def claim(control, name, ttl=3500):
    """Atomic insert arbitrates re-dispatch. Release only one's own lease."""
    now = int(time.time())
    key = 'lease-' + name
    lease = uuid.uuid4().hex
    current = one(control, {'_key': key})
    if current and current['until'] <= now:
        erase(control, {'_key': key, 'lease': current['lease'], 'until': current['until']})
    try:
        control.insert(dict(_key=key, lease=lease, until=now+ttl, kind='lease'))
    except Exception as exc:
        raise ValueError('Another member owns this job or the KV writer is unavailable') from exc

    def guard():
        active = one(control, {'_key': key})
        require(active and active['lease'] == lease and active['until'] > time.time(),
                'Writer lease expired. The previous publication remains active.')
    try:
        yield guard
    finally:
        erase(control, {'_key': key, 'lease': lease})


def checksum(page):
    digest = hashlib.sha256()
    for row in page:
        digest.update(row['payload'].encode('ascii'))
    return digest.hexdigest()


class Published:
    def __init__(self, collection, lane, config, now=None):
        self.collection = collection
        self.lane = lane
        head = one(collection, {'kind': 'head', 'config': config}, 'ordinal:-1')
        require(head, 'No published snapshot for this configuration. Check Firewall capacity.')
        self.stamp = int(head['stamp'])
        require(-60 <= (now or time.time())-self.stamp <= AGE_LIMIT,
                'Traffic snapshot is stale. Check Firewall capacity.')
        self.version = head['snapshot']
        self.meta = json.loads(head['manifest'])
        require(self.meta['lane'] == lane and self.meta['version'] == 1,
                'Unexpected snapshot format')

    def read(self):
        count = 0
        for seq, expected in enumerate(self.meta['pages']):
            rows = read_page(self.collection, self.version, seq, expected)
            for row in rows:
                for value in segments.decode(self.lane, row['payload']):
                    count += 1
                    yield value
        require(count == self.meta['records'], 'Snapshot record count mismatch')


def read_page(collection, version, page, expected):
    rows = collection.query(query={'snapshot': version, 'page': page, 'kind': 'block'},
                            sort='part:1', limit=PAGE+1)
    require(len(rows) == expected[0] and checksum(rows) == expected[1],
            'Incomplete snapshot page. Retry after KV replication catches up.')
    return rows


def publish(collection, lane, config, blocks, stamp, guard, details):
    """Bounded staging with read-after-write verification and a single commit."""
    version = uuid.uuid4().hex
    pages, pending, total, manifest = [], [], 0, None
    digest = hashlib.sha256()
    for row in blocks:
        require(manifest is None and row['lane'] == lane, 'Invalid snapshot stream')
        if row['part']:
            raw = row['payload']
            total += len(raw)
            digest.update(raw.encode('ascii'))
            pending.append(dict(_key=f"{version}-{row['part']}", kind='block', snapshot=version,
                                part=row['part'], page=len(pages), stamp=stamp, payload=raw))
        else:
            manifest = json.loads(row['payload'])
        if pending and (len(pending) == PAGE or manifest is not None):
            collection.batch_save(*pending)
            expected = (len(pending), checksum(pending))
            read_page(collection, version, len(pages), expected)
            pages.append(expected)
            pending.clear()
    require(manifest and manifest['blocks'] == sum(p[0] for p in pages) and
            digest.hexdigest() == manifest['checksum'], 'Snapshot manifest mismatch')
    manifest.update(details, lane=lane, pages=pages, encoded=total)
    guard()
    collection.insert(dict(_key='head-'+version, snapshot=version, config=config, kind='head',
                           stamp=stamp, ordinal='%012d-%012d' % (details['end'], stamp),
                           manifest=json.dumps(manifest, separators=(',', ':'))))
    return dict(records=manifest['records'], blocks=manifest['blocks'], encoded=total,
                end=details['end'], snapshot=version, skipped=manifest.get('skipped', 0))
