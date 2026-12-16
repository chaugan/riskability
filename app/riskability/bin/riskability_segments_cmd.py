"""Chunked storage and aggregate checks over authorized observations."""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from splunklib.searchcommands import Configuration, EventingCommand, Option, dispatch  # noqa: E402
from riskability import segments  # noqa: E402


@Configuration()
class RiskabilitySegmentsCommand(EventingCommand):
    mode = Option(require=True)
    criteria = Option()
    origin = Option()
    target = Option()
    hops = Option(default='10')
    minimum = Option(default='0')
    days = Option(default='30')

    def __init__(self):
        super().__init__()
        self.writer = segments.Writer('traffic')
        self.reader = None
        self.addresses = {}
        self.projection = segments.Projection()

    def transform(self, records):
        v = {}
        try:
            if self.mode == 'check' and self.criteria:
                v = json.loads(self.criteria)
                if not isinstance(v, dict):
                    raise ValueError('Invalid subnet check')
            if self.mode in ('publish', 'coverage'):
                from riskability.traffic_jobs import Jobs
                from riskability.traffic import entry_lookup
                for row in records:
                    if self.mode == 'publish':
                        self.projection.add(row)
                    elif row.get('address'):
                        self.addresses[row['address'].lower()] = False
                        if len(self.addresses) > segments.MAX_IDENTITIES:
                            raise ValueError('Address coverage budget exceeded')
                if not self._finished:
                    return
                jobs = Jobs(self.service)
                if self.mode == 'publish':
                    yield jobs.run('project', projection=self.projection)
                else:
                    source = jobs.read('traffic')
                    for row in source.read():
                        for field in ('src_ip', 'dest_ip'):
                            value = row[field].lower()
                            if value in self.addresses:
                                self.addresses[value] = True
                    config = entry_lookup(jobs.config)('')
                    yield dict(rk_edge_total=source.meta['records'], rk_edge_newest=source.meta['latest'],
                               rk_epc=config['entry_points_configured'],
                               rk_const_ep=config['entry_constant_declared'],
                               rk_names=config['entry_names_text'], rk_graph=0)
                    for address, found in self.addresses.items():
                        if found:
                            yield dict(address=address, rk_graph=1)
                return
            if self.mode == 'pack':
                yield from segments.pack(self.writer, records)
                if self._finished:
                    yield from self.writer.finish()
                return
            if self.mode not in ('unpack', 'project', 'check'):
                raise ValueError('Unknown segment operation')
            if self.reader is None:
                self.reader = segments.Reader('pairs' if self.mode == 'check' else 'traffic')
            for row in records:
                if self.mode == 'project' and not row.get('lane'):
                    self.projection.add(row)
                else:
                    self.reader.add(row)
            if not self._finished:
                return
            now = int(time.time())
            self.reader.verify(now)
            if self.mode == 'unpack':
                yield from self.reader.read()
            elif self.mode == 'project':
                yield from self.projection.build(self.reader)
            else:
                result = segments.check(self.reader.read(), v.get('origin', self.origin),
                                        v.get('target', self.target), int(v.get('hops', self.hops)),
                                        int(v.get('minimum', self.minimum)), int(v.get('days', self.days)), now)
                yield dict(result, request=v.get('request', ''), captured=self.reader.stamp, skipped=self.reader.meta['skipped'],
                           observations=self.reader.meta['observations'], problem='')
        except Exception as exc:
            if self.mode == 'check' and self._finished and isinstance(exc, ValueError):
                yield {'problem': str(exc), 'request': v.get('request', '') if isinstance(v, dict) else ''}
            else:
                self.error_exit(exc, 'Traffic snapshot failed: %s' % exc)


dispatch(RiskabilitySegmentsCommand, sys.argv, sys.stdin, sys.stdout, __name__)
