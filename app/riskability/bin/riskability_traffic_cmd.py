"""Administrative firewall jobs dispatched by the search head cluster scheduler."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from splunklib.searchcommands import Configuration, GeneratingCommand, Option, dispatch  # noqa: E402
from riskability.traffic_jobs import Jobs  # noqa: E402
from riskability.traffic import entry_lookup  # noqa: E402


@Configuration()
class Traffic(GeneratingCommand):
    mode = Option(require=True)
    begin = Option()
    end = Option()
    model = Option()

    def generate(self):
        jobs = Jobs(self.service)
        if self.mode == 'verify':
            yield jobs.verify(self.model)
        elif self.mode == 'read':
            source = jobs.read('traffic')
            lookup = entry_lookup(jobs.config)
            for row in source.read():
                yield dict(row, **lookup(row['src_ip']), fw_edges=source.meta['records'],
                           fw_last_event=source.meta['latest'])
        else:
            yield jobs.run(self.mode, begin=int(self.begin) if self.begin else None,
                           end=int(self.end) if self.end else None)


dispatch(Traffic, sys.argv, sys.stdin, sys.stdout, __name__)
