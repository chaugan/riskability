"""Small offline protocol tests. No search head, network or throughput probes."""
import copy
import json
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app/riskability'
sys.path.insert(0, str(APP / 'bin'))
from riskability import firewall, segments, traffic as plan, traffic_jobs as jobs, traffic_store as store

NOW = int(time.time())
END = plan.hour(NOW)
H = plan.HOUR
CFG = firewall.validate(dict(index='permits', collection_mode='incremental', lookback_days='1'))
FLOW = dict(src_ip='192.0.2.1', dest_ip='198.51.100.1', protocol='tcp', port='443',
            edge_first_seen=END-300, edge_last_seen=END-120, sessions='9')
BATCH = 'a'*32


class Collection:
    def __init__(self):
        self.docs = {}
        self.read_limits = []

    def insert(self, row):
        if row['_key'] in self.docs:
            raise ValueError('conflict')
        self.batch_save(row)

    def batch_save(self, *rows):
        for row in rows:
            self.docs[row['_key']] = copy.deepcopy(row)

    def delete(self, query):
        for row in self.query(json.loads(query), _maintenance=True):
            self.docs.pop(row['_key'])

    def query(self, query, sort='_key:1', limit=99999, _maintenance=False):
        def match(row):
            for name, value in query.items():
                if name not in row:
                    return False
                if isinstance(value, dict):
                    for op, arg in value.items():
                        if not {'$lt': row[name] < arg, '$gt': row[name] > arg}[op]:
                            return False
                elif row[name] != value:
                    return False
            return True
        field, direction = sort.split(':')
        if not _maintenance:
            self.read_limits.append(limit)
        return sorted(filter(match, self.docs.values()), key=lambda r: r[field],
                      reverse=direction == '-1')[:limit]


def service(config=CFG):
    data = {n: SimpleNamespace(data=Collection()) for n in
            ['riskability_trafficcontrol', *jobs.LANES.values()]}
    return SimpleNamespace(kvstore=data,
        confs={'riskability_firewall': {'settings': SimpleNamespace(content=dict(config))}})


def revision(slot, rows=0, sessions=0):
    return plan.Revision(slot, BATCH, NOW, rows, sessions)


def complete(end):
    return {i: revision(i) for i in range(end-24*H, end, H)}


class TestEnterprise(unittest.TestCase):
    def test_spl(self):
        for mode in ('datamodel', 'index'):
            cfg = dict(CFG, mode=mode)
            spl = plan.capture_search(cfg, END-H*2, END, BATCH)
            self.assertIn('edge_last_seen, rkslot', spl)
            self.assertIn('BY src_ip, dest_ip, port, protocol, rkslot', spl)
            self.assertIn('collect index=riskability_firewall_summary output_format=hec run_in_preview=false', spl)
            self.assertNotIn('| head', spl)
            self.assertIn('mvrange(', spl)
            self.assertIn('rkkind="marker"', spl)
            if mode == 'datamodel':
                self.assertIn('tstats summariesonly=false', spl)
                self.assertIn('_time span=', spl)
                self.assertIn('tstats summariesonly=true', plan.hourly(cfg, True))
                self.assertIn('All_Traffic.action="allowed"', spl)
            else:
                self.assertIn('search index=permits action="allowed"', spl)
        for value in ('*', 'index | delete', 'permits', '"oops'):
            with self.assertRaises(ValueError):
                plan.summary_index(dict(CFG, summary_index=value))
        for start in (END+H, END-1, END-49*H):
            with self.assertRaises(ValueError):
                plan.capture_search(CFG, start, END, BATCH)

    def test_generation(self):
        self.assertEqual(plan.config_id(CFG), plan.config_id(dict(CFG, lookback_days='7')))
        self.assertNotEqual(plan.config_id(CFG), plan.config_id(dict(CFG, index='elsewhere')))
        self.assertNotEqual(plan.fingerprint(CFG), plan.fingerprint(dict(CFG, entry_points='192.0.2.0/24')))

    def test_gap_and_overlap(self):
        a,b = END-4*H, END
        markers = [dict(rkslot=a, rkbatch='a'*32, rkrows=1, rktotal=4),
                   dict(rkslot=a, rkbatch='b'*32, rkrows=1, rktotal=7),
                   dict(rkslot=b-H, rkbatch='b'*32, rkrows=0, rktotal=0)]
        acks = {x*32:dict(begin=a,end=b,started=i) for i,x in enumerate('ab')}
        self.assertFalse(plan.select(markers, {}, a, b))
        revisions = plan.select(reversed(markers*2), acks, a, b)
        self.assertEqual(revisions[a].sessions, 7)
        self.assertEqual(plan.gap(revisions, a,b,12), (a+H,b-H))
        self.assertEqual(plan.gap({}, a,b,1), (b-H,b))
        self.assertIsNone(plan.gap(complete(END), END-24*H, END, 12))
        self.assertIn('max(rkcount)', plan.merge_search(CFG,revisions))
        self.assertNotIn('a'*32, plan.merge_search(CFG,revisions))

    def test_verification(self):
        rev = revision(END-H, 1, 9)
        selected = {rev.slot:rev}
        data = dict(FLOW, rktype='data')
        audit = dict(rktype='audit', src_ip=rev.key, rows=1, sessions=9)
        self.assertEqual(list(plan.verified_rows([audit, data], selected)), [data])
        for rows in ([data], [audit], [audit, audit, data], [audit, data, data],
                     [dict(audit,rows=2), data], [dict(audit,sessions=4), data]):
            with self.assertRaises(ValueError):
                list(plan.verified_rows(rows, selected))

    def test_reader_stream(self):
        fake = SimpleNamespace(jobs=SimpleNamespace(export=lambda *a, **k: []))
        for rows in ([], [FLOW], [FLOW, {'rk_stream_rows':2}], [{'rk_stream_rows':0},FLOW]):
            with patch.object(jobs.results,'JSONResultsReader',return_value=iter(rows)), self.assertRaises(ValueError):
                list(jobs.export(fake,'search test',0,1))
        with patch.object(jobs.results,'JSONResultsReader',return_value=iter([FLOW, {'rk_stream_rows':1}])):
            self.assertEqual(list(jobs.export(fake,'search test',0,1)), [FLOW])

    def test_lease_fence(self):
        c = Collection()
        with store.claim(c,'capture') as guard:
            guard()
            with self.assertRaises(ValueError):
                with store.claim(c,'capture'):
                    self.fail()
            c.docs['lease-capture']['until'] = 1
            with store.claim(c,'capture') as other:
                other()
                with self.assertRaises(ValueError):
                    guard()
            c.insert(dict(_key='lease-capture', lease='successor', until=NOW+500))
        self.assertEqual(c.docs['lease-capture']['lease'], 'successor')

    def test_capture_and_model_lag(self):
        j = jobs.Jobs(service(dict(CFG, mode='datamodel')))
        def query(text, start, end):
            self.assertEqual((start, end), (j.end-7200,j.end))
            if 'collect index' in text:
                return [dict(dispatched=3)]
            return [dict(n=5 if 'summariesonly=true' in text else 8)]
        j.query = query
        self.assertEqual(j.run('capture')['coverage'], 'lagging')
        self.assertEqual(len(j.control.query({'kind':'receipt'})), 1)
        j.query = lambda *a: []
        with self.assertRaises(RuntimeError):
            j.run('capture')
        self.assertEqual(len(j.control.query({'kind':'receipt'})), 1)

    def test_publication(self):
        svc = service()
        j = jobs.Jobs(svc)
        ready = complete(j.end)
        j.catalog = lambda: ready
        j.rows = lambda selected: iter([FLOW])
        self.assertEqual(j.run('refresh')['sessions'], 9)
        first = j.read('traffic')
        # A second member has the same logical snapshot without any local file.
        other = jobs.Jobs(svc)
        self.assertEqual(list(other.read('traffic').read()), [FLOW])
        j.catalog = lambda: {}
        self.assertEqual(j.run('refresh')['state'], 'incomplete')
        self.assertEqual(other.read('traffic').version,first.version)
        j.catalog = lambda: ready
        def interrupted(selected):
            yield FLOW
            raise ValueError('peer down')
        j.rows = interrupted
        with self.assertRaises(RuntimeError):
            j.run('refresh')
        self.assertEqual(other.read('traffic').version,first.version)
        status = other.run('project', projection=segments.Projection())
        self.assertEqual(status['latest'], int(FLOW['edge_last_seen']))
        self.assertEqual(len(list(other.read('pairs').read())), 1)
        self.assertEqual(other.read('pairs').meta['upstream'], first.version)
        source = j.kv(jobs.LANES['traffic'])
        self.assertLessEqual(max(source.read_limits), store.PAGE+1)
        source.docs[first.version+'-1']['payload'] = 'truncated'
        with self.assertRaises(ValueError):
            list(first.read())

    def test_partial_kv_failure_and_retention(self):
        svc = service(dict(CFG, collection_mode='snapshot'))
        j = jobs.Jobs(svc)
        self.assertEqual(j.run('capture')['state'], 'disabled')
        j.query = lambda text,*a: [FLOW] if 'index=permits' in text else []
        j.run('refresh')
        published = j.read('traffic')
        c = j.kv(jobs.LANES['traffic'])
        with patch.object(c, 'batch_save', return_value=None), self.assertRaises(RuntimeError):
            j.run('refresh')
        self.assertEqual(j.read('traffic').version, published.version)
        with self.assertRaises(ValueError):
            store.Published(c, 'traffic', j.config_key, now=NOW+9000)
        c.insert(dict(_key='orphan', kind='block', stamp=NOW-18000))
        j.maintenance()
        self.assertNotIn('orphan', c.docs)
        self.assertEqual(list(published.read()), [FLOW])
        svc.confs['riskability_firewall']['settings'].content['index'] = 'another'
        with self.assertRaises(ValueError):
            jobs.Jobs(svc).read('traffic')

    def test_entry_matching(self):
        lookup = plan.entry_lookup(dict(CFG,entry_points='192.0.2.0/24 | Test | occasional\n192.0.2.1 | Test2 | constant'))
        self.assertEqual(lookup('192.0.2.1')['entry_pressure'], 'constant')
        self.assertEqual(lookup('::ffff:192.0.2.1')['entry_text'], '192.0.2.0/24 192.0.2.1/32')
        self.assertEqual(lookup('192.0.2.2')['entry_pressure'], 'occasional')
        self.assertFalse(lookup('bad')['from_entry'])

    def test_capacity_chart_fields(self):
        view = ET.parse(APP / 'default/data/ui/views/riskability_capacity.xml')
        query = view.findtext('./search/query')
        columns = query.split('| table ')[-1].split()
        for field in ('encoded','blocks','elapsed','asof','config','latest','coverage','model_events','summarized_events'):
            self.assertIn(field, columns)
        self.assertIn('riskability_capacity.js',view.getroot().get('script'))
        self.assertNotIn('tstats', query)
        self.assertIn('kind="status"',query)
        import subprocess
        js = APP / 'appserver/static/riskability_capacity.js'
        subprocess.run(['node','--check',str(js)],check=True)
        subprocess.run(['node','-e', """
            const {report,signal,bytes}=require(process.argv[1]), assert=require('assert');
            const r={job:'refresh',config:'a',state:'complete',records:20,started:5,end:5};
            const p={...r,job:'project',started:7};
            const probe={...p,job:'verify',model_events:3,summarized_events:3,started:9};
            assert.strictEqual(report([],12),null);
            assert.equal(report([r,p,probe],12).state[0],'good');
            assert.equal(report([r,p,probe],12).check,probe);
            assert.equal(report([r,p],8000).state[0],'bad');
            assert.equal(report([r,{...p,end:3}],12).pair,null);
            assert.equal(report([r,p,{...r,config:'b',started:12}],12).pair,null);
            assert.equal(report([r,p,{...r,state:'failed',started:10}],12).state[0],'bad');
            assert.equal(signal({...p,coverage:'lagging'})[0],'warn');
            assert.equal(bytes(916),'916 B');assert.equal(bytes(2040),'1.99 KiB');
        """,str(js)],check=True)

    def test_manual_comparison(self):
        j=jobs.Jobs(service(dict(CFG,collection_mode='snapshot')))
        def count(text,begin,end):
            self.assertEqual(end-begin,24*H)
            self.assertIn('FROM datamodel=Network_Traffic.All_Traffic',text)
            self.assertNotIn('collect index',text)
            return [dict(n=4 if 'summariesonly=true' in text else 5)]
        j.query=count
        result=j.verify()
        self.assertEqual(result['coverage'],'lagging')
        self.assertEqual(result['source'],'index')
        self.assertEqual(result['message'],'Network_Traffic.All_Traffic')
        self.assertEqual(result['model_events'],5)
        self.assertEqual(result['summarized_events'],4)
        with self.assertRaises(ValueError):
            j.verify('name | makeresults')
        j.query=lambda *args: []
        with self.assertRaises(ValueError):
            j.verify()
        self.assertFalse(j.kv(jobs.LANES['traffic']).docs)

    def test_integration(self):
        import configparser
        for app in ('TA-riskability-indexes','TA-riskability-ai'):
            cp = configparser.ConfigParser(interpolation=None)
            cp.read(ROOT/'app'/app/'default/indexes.conf')
            for name in cp.sections():
                self.assertEqual(cp[name]['repFactor'], 'auto')
        for view in ('riskability_routes','riskability_capacity','riskability_firewall'):
            ET.parse(APP / 'default/data/ui/views' / (view+'.xml'))
        for command in ('traffic','subnets'):
            self.assertIn('[riskability'+command+']',(APP/'default/commands.conf').read_text())
        self.assertIn('riskability_trafficcontrol', (APP/'metadata/default.meta').read_text())


if __name__ == '__main__':
    unittest.main()
