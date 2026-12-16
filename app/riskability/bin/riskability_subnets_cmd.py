"""Aggregate checks pinned to a single committed, role-protected snapshot."""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from splunklib.searchcommands import Configuration, GeneratingCommand, Option, dispatch  # noqa: E402
from riskability.traffic_jobs import Jobs  # noqa: E402
from riskability import firewall, segments  # noqa: E402


@Configuration()
class Subnets(GeneratingCommand):
    criteria = Option(require=True)
    grace_days = Option(default='7')

    def generate(self):
        request = ''
        try:
            v = json.loads(self.criteria)
            if not isinstance(v, dict):
                raise ValueError('Invalid check')
            request = v.get('request', '')
            jobs = Jobs(self.service)
            source = jobs.read('pairs')
            if v.get('kind') == 'destination':
                origin, target = v.get('origin'), v.get('target')
                if (not isinstance(origin, str) or not 1 <= len(origin) <= 255 or
                        not isinstance(target, str) or '/' not in target or len(target) > 55):
                    raise ValueError('Choose a source and a destination CIDR.')
                if '/' in origin:
                    if origin not in {e[0] for e in firewall.parse_entries(jobs.config['entry_points'])}:
                        raise ValueError('Select a configured entry network.')
                    args = dict(entry=origin)
                else:
                    owners = jobs.kv('riskability_hostaddr').query(query={'hostname': origin}, limit=1025)
                    args = dict(owners=owners, grace=86400 * int(self.grace_days))
                result = segments.destination(source.read(), target, source.meta['begin'],
                                              source.meta['end'], **args)
                yield dict(result, request=request, captured=source.stamp, through=source.meta['end'],
                           since=source.meta['begin'], skipped=source.meta['skipped'], problem='')
                return
            days = int(v.get('days', jobs.days))
            if days > jobs.days:
                raise ValueError('The configured firewall window is %d days. Choose a shorter window.' % jobs.days)
            # Anchor to snapshot end. Incremental mode uses complete hours.
            end = source.meta['end']
            result = segments.check(source.read(), v['origin'], v['target'], int(v['hops']),
                                    int(v['minimum']), days, end)
            yield dict(result, request=request, captured=source.stamp, through=end,
                       skipped=source.meta['skipped'], observations=source.meta['observations'],
                       checked=int(time.time()), problem='')
        except ValueError as exc:
            yield dict(problem=str(exc), request=request)


dispatch(Subnets, sys.argv, sys.stdin, sys.stdout, __name__)
