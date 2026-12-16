"""One scheduled writer per stage, restartable on any SHC member."""
from __future__ import annotations

import re
import time
import uuid

from splunklib import results
from . import firewall, segments, traffic as plan
from .traffic import require, HOUR, DAY
from .traffic_store import Published, PARTITIONS, GRACE, publish, erase, claim

LANES = {'traffic': 'riskability_servicepages', 'pairs': 'riskability_pairpages'}


def settings(service):
    raw = service.confs['riskability_firewall']['settings'].content
    return firewall.validate({k: raw[k] or '' for k in firewall.FIELDS if k in raw})


def export(service, query, begin, end):
    """Distinguish a valid empty result from a failed, partial or truncated job."""
    stream = service.jobs.export(query + '\n| appendpipe [stats count AS rk_stream_rows]',
                                 earliest_time=str(begin), latest_time=str(end),
                                 output_mode='json', preview='false')
    received, total = 0, None
    for row in results.JSONResultsReader(stream):
        if isinstance(row, results.Message):
            require(str(row.type).upper() in ('INFO', 'DEBUG'),
                    'Splunk reported incomplete results. Check the dispatch log and peer health.')
            continue
        require(total is None, 'Unexpected data after the end of the search')
        if 'rk_stream_rows' in row:
            total = int(row['rk_stream_rows'])
        else:
            received += 1
            yield row
    require(total == received, 'Search stream interrupted before all results arrived')


class Jobs:
    def __init__(self, service):
        self.started = time.time()
        self.service = service
        self.config = settings(service)
        self.feed = plan.config_id(self.config)
        self.config_key = plan.fingerprint(self.config)
        self.days = int(self.config['lookback_days'])
        self.incremental = self.config['collection_mode'] == 'incremental'
        self.now = int(time.time())
        self.end = plan.hour(self.now) if self.incremental else self.now
        self.start = self.end - self.days*DAY

    def kv(self, name):
        return self.service.kvstore[name].data

    @property
    def control(self):
        return self.kv('riskability_trafficcontrol')

    def read(self, lane):
        return Published(self.kv(LANES[lane]), lane, self.config_key)

    def query(self, query, begin=None, end=None):
        return export(self.service, query, self.start if begin is None else begin,
                      self.end if end is None else end)

    def catalog(self):
        receipts = {}
        cursor = ''
        while True:
            batch = self.control.query(query={'kind': 'receipt', 'feed': self.feed,
                                              'end': {'$gt': self.start}, '_key': {'$gt': cursor}},
                                       sort='_key:1', limit=500)
            if not batch:
                break
            for doc in batch:
                receipts[doc['batch']] = doc
            cursor = batch[-1]['_key']
        return plan.select(self.query(plan.marker_search(self.config)), receipts, self.start, self.end)

    def maintenance(self):
        # Keep older hours across lookback changes. Bound abandoned captures,
        # process crashes and missed maintenance without ever deleting a lease.
        erase(self.control, {'kind': 'receipt', 'end': {'$lt': self.now - 92*DAY}})
        erase(self.control, {'kind': 'status', 'started': {'$lt': self.now - 7*DAY}})
        for name in LANES.values():
            erase(self.kv(name), {'stamp': {'$lt': self.now-GRACE}})

    def compare(self, config, begin, end):
        # Apply the same permitted-action predicate to both counts. A missing
        # model or interrupted search must never be reported as a quiet hour.
        source = firewall.edges_definition(config)
        count = '| tstats summariesonly=true count AS n FROM ' + source.split(' FROM ', 1)[1].split(' BY ', 1)[0]
        def events(text):
            rows = list(self.query(text, begin, end))
            require(len(rows) == 1 and 'n' in rows[0], 'No data model count returned')
            return int(rows[0]['n'])
        return plan.coverage(events(count.replace('summariesonly=true', 'summariesonly=false', 1)),
                             events(count))

    def verify(self, model=None):
        """Explicit admin comparison. Never switch sources or publish traffic."""
        cfg = dict(self.config, mode='datamodel')
        if model is not None:
            require(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}', model), 'Invalid data model name')
            cfg['datamodel'] = model
        require(firewall.configured(cfg), 'Configure the model and dataset first')
        end = plan.hour(self.now)
        begin = end - min(self.days, 2)*DAY
        result = self.compare(cfg, begin, end)
        return self.status('verify', 'complete', begin=begin, end=end,
                           message=cfg['datamodel'] + '.' + cfg['dm_object'], **result)

    def capture(self, begin, end, guard):
        require(self.start <= begin < end <= self.end, 'Repair must be inside the retained window')
        batch = uuid.uuid4().hex
        query = plan.capture_search(self.config, begin, end, batch)
        completed = list(self.query(query, begin, end))
        require(len(completed) == 1 and 'dispatched' in completed[0], 'Summary write did not finish')
        details = dict(begin=begin, end=end, batch=batch, hours=(end-begin)//HOUR)
        if self.config['mode'] == 'datamodel':
            details.update(self.compare(self.config, begin, end))
        guard()
        self.control.insert(dict(_key='receipt-'+batch, kind='receipt', feed=self.feed,
                                 started=self.now, **details))
        return details

    def rows(self, selected):
        if self.incremental:
            if any(r.rows for r in selected.values()):
                yield from plan.verified_rows(self.query(plan.merge_search(self.config, selected)), selected)
        else:
            definition = firewall.edges_definition(self.config)
            yield from self.query(definition if definition.startswith('search ') else '| '+definition)
        # Imports are live state, not immutable historical events. Read once
        # per publication rather than appending them to every hourly partition.
        yield from self.query('''| makeresults | where 1=0
| `riskability_append_evidence(flow)`
| eval edge_first_seen=coalesce(edge_first_seen,observed_at), edge_last_seen=coalesce(edge_last_seen,observed_at)
| where stale_after>=now() AND edge_last_seen>=%d AND edge_last_seen<%d
| fields src_ip dest_ip port protocol sessions edge_first_seen edge_last_seen''' % (self.start, self.end))

    def refresh(self, guard):
        selected = self.catalog() if self.incremental else {}
        if self.incremental and len(selected) != self.days * 24:
            begin, end = plan.gap(selected, self.start, self.end, 12)
            return dict(state='incomplete', hours=len(selected), missing=self.days*24-len(selected),
                        begin=begin, end=end,
                        message='Next missing interval [%d, %d) UTC epoch seconds. No new snapshot.' % (begin, end))
        counts = dict(sessions=0, latest=0, begin=self.start, end=self.end)
        def observed():
            for row in self.rows(selected):
                counts['sessions'] += int(float(row.get('sessions') or 0))
                counts['latest'] = max(counts['latest'], int(float(row.get('edge_last_seen') or 0)))
                yield row
        def blocks():
            writer = segments.Writer('traffic', self.now, PARTITIONS)
            yield from segments.pack(writer, observed())
            yield from writer.finish()
        return publish(self.kv(LANES['traffic']), 'traffic', self.config_key,
                       blocks(), self.now, guard, counts) | counts

    def project(self, guard, projection):
        source = self.read('traffic')
        blocks = projection.build(source, PARTITIONS)
        return publish(self.kv(LANES['pairs']), 'pairs', self.config_key, blocks, source.stamp,
                       guard, dict(end=source.meta['end'], begin=source.meta['begin'],
                                   upstream=source.version, latest=source.meta['latest'])) | {'latest': source.meta['latest']}

    def status(self, mode, state, **details):
        # Immutable receipts keep an older, slower member from overwriting
        # the status of a more recent dispatch.
        data = dict(_key=uuid.uuid4().hex, kind='status', job=mode, state=state,
                    config=self.config_key, started=self.started, finished=time.time(),
                    source=self.config['mode'], collection_mode=self.config['collection_mode'],
                    lookback_days=self.days, **details)
        self.control.insert(data)
        return data

    def run(self, mode, projection=None, begin=None, end=None):
        require(mode in ('capture', 'backfill', 'refresh', 'project', 'repair'), 'Unknown job')
        if not self.incremental and mode in ('capture', 'backfill', 'repair'):
            return dict(job=mode, state='disabled')
        if mode == 'repair':
            require(begin is not None and end is not None, 'Supply begin and end UTC epoch seconds')
        with claim(self.control, mode) as lease:
            def guard():
                lease()
                require(plan.fingerprint(settings(self.service)) == self.config_key,
                        'Configuration changed during collection')
            try:
                if mode == 'refresh':
                    self.maintenance()
                    info = self.refresh(guard)
                elif mode == 'project':
                    info = self.project(guard, projection)
                elif mode == 'backfill':
                    selected = self.catalog()
                    missing = self.days * 24 - len(selected)
                    interval = plan.gap(selected, self.start, self.end, 12)
                    info = self.capture(*interval, guard) if interval else {}
                    info.update(missing=missing)
                else:
                    if mode == 'capture':
                        begin, end = max(self.start, self.end-int(self.config['repair_hours'])*HOUR), self.end
                    info = self.capture(begin, end, guard)
                return self.status(mode, info.pop('state', 'complete'), **info)
            except Exception as exc:
                self.status(mode, 'failed', message='Search, storage or integrity check failed. Inspect the scheduled job log.')
                raise RuntimeError('Firewall %s failed. %s' % (mode, exc if isinstance(exc, ValueError)
                                                             else type(exc).__name__)) from exc
