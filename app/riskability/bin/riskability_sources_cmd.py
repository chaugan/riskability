"""Process configured Splunk source windows from the scheduled local search."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from splunklib.searchcommands import Configuration, GeneratingCommand, dispatch
from riskability.source_store import SourceStore


@Configuration()
class RefreshSources(GeneratingCommand):
    def generate(self):
        store = SourceStore(self.service, "scheduled", scheduled=True)
        yield from store.refresh()
        store.clean()


dispatch(RefreshSources, sys.argv, sys.stdin, sys.stdout, __name__)
