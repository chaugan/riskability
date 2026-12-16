"""Offline segmentation checks and optional reproducible scale test."""
import itertools
import json
import random
import resource
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app/riskability/bin'))
from riskability import segments as s  # noqa: E402

NOW = 1797402406


def ip(n):
    return s.MAPPED + (0x0a000000+n).to_bytes(4, 'big')


def edge(a, b, marked=False):
    return ip(a), ip(b), 0, 0 if marked else NOW, NOW if marked else 0


def run(rows, **kwargs):
    return s.check(rows, '10.0.0.1', '10.0.0.100', now=NOW, **kwargs)


def read(rows, lane='traffic'):
    reader = s.Reader(lane)
    for row in rows:
        reader.add(row)
    reader.verify(NOW)
    return reader


class Tests(unittest.TestCase):
    def test_destination_totals(self):
        rows = [edge(1, 100), edge(1, 100, True), edge(2, 100, True),
                (ip(1), ip(101), NOW, 0, 0), edge(1, 102), edge(1, 104), edge(6, 102, True)]
        result = s.destination(rows, '10.0.0.100/30', NOW-100, NOW, entry='10.0.0.0/30')
        self.assertEqual(result, dict(observed=3, exposed=1, unattributed=1, latest=NOW))
        with self.assertRaisesRegex(ValueError, 'overlapping'):
            s.destination(rows, '10.0.0.0/24', NOW-100, NOW, entry='10.0.0.0/30')
        with self.assertRaisesRegex(ValueError, 'budget'):
            s.destination(rows, '10.0.0.100/30', NOW-100, NOW, entry='10.0.0.0/30', seconds=-1)

    def test_destination_history_and_self_traffic(self):
        host = dict(address='10.0.0.1', claimants=1, addr_first_seen=NOW-50, addr_last_seen=NOW)
        rows = [(ip(1), ip(100), 0, NOW, NOW-60), edge(1, 2), edge(2, 100, True),
                (ip(1), ip(101), NOW-90, 0, 0), edge(3, 100, True)]
        data = s.destination(rows, '10.0.0.0/24', NOW-100, NOW,
                             owners=[host, dict(host, address='10.0.0.2', claimants=2)])
        self.assertEqual(data, dict(observed=1, exposed=0, unattributed=0, latest=NOW))
        for owners in ([], [host, host], [dict(host, max_gap=8)], [dict(host, claimants=2)]):
            with self.assertRaisesRegex(ValueError, 'verified source'):
                s.destination(rows, '10.0.0.100/30', NOW-100, NOW, owners=owners, grace=7)

    def test_destination_ipv6(self):
        host = dict(address='2001:db8::1', claimants=1, addr_first_seen=NOW-30, addr_last_seen=NOW)
        rows = [(s.address(host['address']), s.address('2001:db8:1::1'), NOW, 0, 0)]
        self.assertEqual(s.destination(rows, '2001:db8:1::/64', NOW-30, NOW, owners=[host])['observed'], 1)
        self.assertEqual(s.destination(rows, '2001:db8:2::/64', NOW-30, NOW, owners=[host])['observed'], 0)

    def test_distance(self):
        for length in (1, 10, 16):
            path = list(range(1, length+1))+[100]
            data = [edge(a,b,True) for a,b in zip(path,path[1:])]
            for minimum in (-1, 0, 1, length):
                self.assertEqual(json.loads(run(data, hops=length, minimum=minimum)['histogram']), {str(length): 1})
            if length > 1:
                self.assertFalse(run(data, hops=length-1)['matched'])

    def test_no_cycle_credit(self):
        data = [edge(1,2), edge(2,3,True), edge(3,2,True), edge(2,100)]
        self.assertFalse(run(data, minimum=1)['matched'])
        data.extend([edge(1,4,True),edge(4,3)])
        self.assertEqual(run(data, minimum=2)['histogram'], '{"4": 1}')
        self.assertFalse(run(data, minimum=-1)['matched'])
        self.assertEqual(run(data)['histogram'], '{"2": 1}')
        self.assertTrue(run(data, minimum=1, work_limit=1)['partial'])
        self.assertTrue(run(data, minimum=1, state_limit=1)['partial'])

    def test_against_reference(self):
        rng = random.Random(811)
        nodes = [1,2,3,4,5,6,100]
        for _ in range(5000):
            data = [edge(a,b,rng.choice([True,False])) for a,b in itertools.permutations(nodes,2) if rng.random()<.46]
            def visit(path, score):
                if path[-1] == ip(100):
                    yield len(path)-1, score
                else:
                    for a,b,_,_,cve in data:
                        if a == path[-1] and b not in path:
                            yield from visit(path+[b],score+bool(cve))
            choices = list(visit([ip(1)],0))
            for k in (-1,0,1,2,3):
                shortest = min((n for n,score in choices if score >= (n if k==-1 else k)),default=0)
                self.assertEqual(json.loads(run(data, minimum=k)['histogram']),{str(shortest): 1} if shortest else {})

    def test_freshness(self):
        data = [(ip(1), ip(100), NOW, 0, NOW-86401)]
        self.assertFalse(run(data, minimum=1, days=1)['matched'])
        self.assertEqual(run(data, minimum=0, days=1)['missing'],1)
        self.assertTrue(run(data, minimum=-1, days=2)['matched'])

    def test_ranges(self):
        for invalid in ('10.0.0.1/8', '0.0.0.0/0','', 'bad', '10.0.0.0/24'):
            with self.assertRaises(ValueError):
                s.check([], invalid,'10.0.0.100')
        self.assertEqual(s.address('::ffff:10.0.0.1'),ip(1))
        self.assertIsNone(s.address('febf::1'))
        a,b = map(s.address,['2001:db8::1','2001:db8:1::1'])
        self.assertTrue(s.check([(a,b,NOW,0,0)],'2001:db8::/64','2001:db8:1::/64',now=NOW)['matched'])
        data = [edge(1,100),edge(2,100),edge(2,101),edge(101,102)]
        result = s.check(data,'10.0.0.0/30','10.0.0.100/30',now=NOW)
        self.assertEqual((result['sources'],result['matched'],result['destinations']), (2,2,3))

    def test_storage(self):
        w = s.Writer('traffic',NOW)
        row = dict(zip(s.FIELDS, ['10.0.0.1','10.0.0.100','443','tcp','100',NOW-60,NOW]))
        packed = list(s.pack(w, [row]*10000))+list(w.finish())
        self.assertEqual(len(list(read(reversed(packed)).read())),10000)
        for bad in (packed[1:],packed[:-1],packed+[packed[0]],packed[:-1]+[dict(packed[-1],generation='mixed')],
                    [dict(packed[0], payload='bad')]+packed[1:]):
            with self.assertRaises(ValueError):
                read(bad)
        with self.assertRaises(ValueError):
            read(packed).verify(NOW+7201)
        self.assertEqual(list(read(s.Writer('traffic',NOW).finish()).read()),[])
        for claim, proto, until, grade in [(1,'tcp',NOW,1),(2,'tcp',NOW,0),(1,'udp',NOW,0),(1,'tcp',NOW-1,0)]:
            p = s.Projection()
            p.add(dict(address='10.0.0.100',addr_first_seen=NOW-100,addr_last_seen=until,claimants=claim,grace=60,hostname='example'))
            p.add(dict(address='0.0.0.0',port='443',protocol=proto,bind_scope='wildcard',purl='pkg:generic/example@1',has_cve=1,hostname='example'))
            rows = read(p.build(read(packed)), 'pairs')
            self.assertEqual(run(rows.read(), minimum=1)['matched'],grade)
            self.assertEqual(rows.meta['records'],1)


def benchmark(count, cyclic=False):
    # Ten broad layers. Each IP has ten onward observations, with many
    # convergent alternatives. Never materialize the combinations.
    width = count // 100
    w = s.Writer('pairs',NOW)
    parts = []
    start = time.monotonic()
    for layer in range(10):
        for i in range(width):
            for d in range(10):
                src = ip(layer*65536+i)
                # In the cyclic case two of ten links lead to the previous
                # layer, so a route counter cannot assume a tree or a DAG.
                dest_layer = max(0, layer-1) if cyclic and d >= 8 else layer+1
                dst = ip(dest_layer*65536+(i+d)%width)
                parts.extend(w.add(s.PAIR.pack(src,dst,0,0,NOW)))
    parts.extend(w.finish())
    print('cyclic' if cyclic else 'layered', 'observations',w.count,'KV rows',len(parts),'payload bytes',w.size,'encode seconds',round(time.monotonic()-start,3))
    for k in (0,-1,3):
        start = time.monotonic()
        result = s.check(read(parts,'pairs').read(), '10.0.0.0/16','10.10.0.0/16',minimum=k,now=NOW)
        print(k,result['histogram'],result['partial'],'decode+check seconds',round(time.monotonic()-start,3),
              'peak RSS KiB',resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        assert not result['partial'] and result['matched']==width


if __name__ == '__main__':
    if '--benchmark' in sys.argv:
        benchmark(1000000)
        benchmark(1000000, cyclic=True)
    else:
        unittest.main()
