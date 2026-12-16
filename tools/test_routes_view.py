#!/usr/bin/env python3
"""Check the shared chart, Routes MVC contract and actual map layout in Node."""
import subprocess
from pathlib import Path
import xml.etree.ElementTree as ET
import re
import sys

ROOT = str(Path(__file__).resolve().parents[1])
VIEW = ROOT + '/app/riskability/default/data/ui/views/riskability_routes.xml'
VIZ = ROOT + '/app/riskability/appserver/static/visualizations/riskability_chart/src/visualization_source.js'
MACROS = ROOT + '/app/riskability/default/macros.conf'

fails = []


def check(cond, msg):
    if not cond:
        fails.append(msg)


view = open(VIEW, encoding='utf-8').read()
walkpy = open(ROOT + '/app/riskability/bin/riskability/walk.py', encoding='utf-8').read()
viz = open(VIZ, encoding='utf-8').read()
macros = open(MACROS, encoding='utf-8').read()

# 1. the tooltip reads what the link carries
link_block = viz[viz.index('var linkData = links.map'):viz.index('var linkData = links.map') + 2500]
check('rkLabel: l.rkLabel' in link_block and 'rkClass: l.rkClass' in link_block,
      'linkData must carry rkLabel and rkClass to the tooltip')
check("' CVEs through this hop'" in viz and "' sessions through this hop'" in viz,
      'the unlabelled tooltip must name sessions for host and port edges and CVEs otherwise')

# 2. every class the view emits is drawn and explained, and in the legend
classes = {'cve', 'foothold', 'unrated', 'permitted'}
for c in classes:
    check(re.search(r'\b%s:\s*\{\s*color:' % c, viz) is not None, 'EDGE_STYLE lacks %s' % c)
    check(re.search(r'\b%s: \'' % c, viz[viz.index('EDGE_SAYS'):]) is not None, 'EDGE_SAYS lacks %s' % c)
    check('"%s"' % c in walkpy, 'the walk never emits class %s' % c)
assets = Path(ROOT) / 'app/riskability/appserver/static'
client = assets / 'riskability_routes.js'
js = client.read_text()
css = client.with_suffix('.css').read_text()
check('rr-legend' in js and 'Selected route' in js, 'explain the highlight')
for grade in classes:
    check('rr-grade-'+grade in css and grade+':' in js, 'missing map evidence category '+grade)
check(re.search(r"permitted:\s*\{[^}]*type: 'dashed'", viz) is not None, 'permitted jumps must be dashed')
check("n.mark === 'reach'" in viz, 'the chart must ring a host marked reach')

# 3. the grading is the CVSS vector, not KEV or EPSS
reach = macros[macros.index('[riskability_cvss_reach]'):macros.index('[riskability_route_hop_class]')]
for letter in ('AV:N', 'PR:N', 'UI:N', 'AV:[LPA]', 'mvsort(rk_ranks),0'):
    check(letter in reach, 'riskability_cvss_reach does not read %s' % letter)
check('mvmap(' in reach, 'the rank must be computed per vector, a CVE can carry several')
check('(C|I|VC|VI):[HC]' in reach and 'rk_down' in reach,
      'availability-only and subsequent-system impacts cannot establish listener exposure')
xml = ET.fromstring(view)
chain = xml.find("search[@id='rk_route_map']/query").text
check('rk_exploit' not in chain and 'EPSS 50%' not in chain,
      'the chain must not grade an edge from KEV or EPSS')
check('lookup riskability_routelisteners_lookup' in macros.split('[riskability_route_edges]')[1].split('iseval')[0] and 'join type=left' not in macros.split('[riskability_route_edges]')[1].split('iseval')[0],
      'the edge macro must grade through riskability_route_hop_class')

# 4. the macro walks findings to ports with lookup, not join
hop = macros[macros.index('[riskability_route_hop_class]'):]
hop = hop[:hop.index('iseval')]
check(re.search(r'\|\s*join\b', hop) is None, 'riskability_route_hop_class must not join')
check('`riskability_route_bindings`' in hop and 'BY hostname package rk_version' in reach
      and 'riskability_exposure_lookup' in reach and 'rk_proto' in reach,
      'match the listener version and keep port and transport together')
check('rk_n_wire' in hop and 'rk_wire_text' in hop,
      'the macro must emit a count and a text, a join keeps only the first multivalue')

# 5. The map and ledger must share a single filtered dataset.
check('inputlookup riskability_routeedges_lookup' in chain and
      'riskabilitywalk mode=view entry=$entry_filter|s$ host=$host_filter|s$ top=$top|s$ classes=$show|s$' in chain,
      'pass all four escaped filters to the view command')
check('riskability_permitted_edges' not in view and 'riskability_fw_edges' not in view,
      'opening Routes must not scan the firewall index')
check('| join ' not in chain and 'lookup riskability_routelisteners_lookup' in chain and
      'lookup riskability_routeports_lookup' in chain, 'use per-service lookups')
ledger = xml.find(".//search[@base='rk_route_map']/query").text
check('port_sessions AS Sessions' in ledger and 'rk_p AS Port' in ledger,
      'never repeat a merged connection count for each port')
check('| head 5000' in chain and 'map_count' in chain and 'Partial data' in js, 'surface capped result sets')
check('rk_capped_hosts' in chain and 'rk_filtered_hosts' in chain and 'rk_capped_hosts' in js,
      'separate filtered and capped counts')
check('<default>all</default>' in view and '<default>25</default>' in view,'default map limits')
check('innerHTML' not in js and 'animation:' not in css and ':focus-visible' in css,
      'use text nodes and support motion and keyboard preferences')
paths = view[view.index('<title>Route summaries'):]
check('riskability_routepaths_lookup' in paths and 'sort 0 - full_cve, - jumps' in paths
      and '| head 500' in paths and 'paths_truncated' in paths and 'full_cve==1' in paths,
      'bounded and labelled saved routes')
check('mvfind(hosts' not in paths and 'like(' in paths, 'do not inject host text into regex')
edge = macros.split('[riskability_route_edges]')[1].split('iseval')[0]
check('`riskability_snapshot_edges`' in edge and 'sum(sessions)' in edge and
      'BY src, dst, kind, port' in edge and 'rk_verified' in edge and 'rk_dst_claim' in edge,
      'attribute the original observations per entry network and enforce ledger eligibility')
find = xml.find(".//row[@id='rk_route_review']//query").text
check('json_extract_exact($route_scope|s$,hostname)' in find and 'json_extract_exact(rk_selected,rk_proto."|".rk_port)' in find
      and 'dedup hostname finding_key' in find and 'BY hostname finding_key' in find
      and 'rk_page' in find and '$review_page|s$' in find
      and '`riskability_base_score`' in find and '`riskability_rank_priority`' in find
      and '`riskability_cvss_reach`' in find, 'service drilldown must use the same priority as Findings')
# Continue guarding the shared ECharts contract used by other dashboards.
check('rows[i][7]' in viz and 'rkNote: cell(8), rkPoint: cell(9), rkPointKind: cell(10)' in viz
      and 'params.data.rkPoint' in viz, 'shared chain click and accessibility data')
check('chainPitch' in viz and 'Math.max(1600, LABEL_PITCH * 60)' in viz
      and 'show: true, formatter: shorten(l.rkLabel, 30)' in viz, 'shared chain labels and height')
ss_block = open(ROOT + '/app/riskability/default/savedsearches.conf', encoding='utf-8').read()
roll = ss_block[ss_block.index('[Riskability - roll up route listeners]'):]
roll = roll[:roll.index('\n[', 1)]
check('inputlookup append=true riskability_exposure_lookup' in roll and 'BY hostname, port, protocol \\' in roll
      and 'values(rk_pkg_text) AS rk_summary' in roll,
      'the listeners roll-up must be one row per host and port, naming the software even with nothing open')
ss = open(ROOT + '/app/riskability/default/savedsearches.conf', encoding='utf-8').read()
walkjob = ss[ss.index('[Riskability - walk observed jumps]'):]
walkjob = walkjob[:walkjob.index('\n[', 1)]
check(ss.count('riskabilitytraffic mode=refresh')==1 and ss.count('`riskability_snapshot_edges`')==2 and 'riskabilitysegments mode=coverage' in ss,
      'a single raw firewall scan serves the scheduled consumers')
check('riskabilitysubnets criteria=$seg_request|s$' in view and 'max_hops=10' in chain and
      'riskabilitywalk mode=grade max_hops=10 compact=true' in walkjob and 'mode=paths max_hops=10' in walkjob,
      'separate IP checks and ten-hop compact map')
check('riskabilitywalk mode=grade' in walkjob and 'riskabilitywalk mode=paths' in walkjob
      and 'outputlookup riskability_routeedges_lookup' in walkjob and 'outputlookup riskability_routepaths_lookup' in walkjob,
      'the walk job must write both collections')
import re as _re
def cron_minute(name):
    block = ss[ss.index('[%s]' % name):]
    return int(_re.search(r'cron_schedule = (\d+) ', block).group(1))
check(cron_minute('Riskability - assess observed permitted traffic') < cron_minute('Riskability - roll up route listeners')
      < cron_minute('Riskability - walk observed jumps'),
      'the walk runs after the assess job and the listeners roll-up')
cmds = open(ROOT + '/app/riskability/default/commands.conf', encoding='utf-8').read()
check('[riskabilitywalk]' in cmds and 'local = true' in cmds[cmds.index('[riskabilitywalk]'):],
      'riskabilitywalk must be declared and local')
for coll in ('riskability_routeports', 'riskability_routeedges', 'riskability_routepaths', 'riskability_routelisteners'):
    cc = open(ROOT + '/app/riskability/default/collections.conf', encoding='utf-8').read()
    tc = open(ROOT + '/app/riskability/default/transforms.conf', encoding='utf-8').read()
    check('[%s]' % coll in cc and 'replicate = false' in cc[cc.index('[%s]' % coll):][:400],
          '%s must exist and not replicate' % coll)
    check('[%s_lookup]' % coll in tc, '%s_lookup must exist' % coll)

check(walkjob.index('outputlookup riskability_routeports_lookup') < walkjob.index('mode=grade'),
      'save service sessions before merge')
subprocess.run(['node', '-e', r"""
const assert = require('node:assert/strict');
const {parseOrder,model,context,layout,scopeOf,routeSteps,customRoute,validateProposal,assess,cveChoices,serviceIndex,matches,matchingGraph}=require(process.argv[1]);
assert.deepEqual(parseOrder('A → web, db').map(s=>s.dst),['web','db']);
assert.throws(()=>parseOrder('A -> web -> A'));
const row=(src,dst,hop,port,service=port)=>({src,dst,hop,src_kind:hop===1?'entry':'host',
    rk_p:service,port_protocol:"tcp",port,sessions:150,port_sessions:service==='22'?30:120,rk_class:'cve'});
const g=model([row('A','web',1,'80'),row('B','db',1,'22'),row('web','db',2,'443','22'),
    row('web','db',2,'443'),row('web','other',2,'bad'),row('web','null',2,'65536')]);
assert.deepEqual([g.edges.length,g.hosts,g.entries,g.internal],[3,2,2,1]);
let selected=g.edges[2];
assert.deepEqual(selected.ports.map(r=>r.port_sessions),[120,30]);
const lit=context(g.edges,selected);
assert.equal(lit.size,2);
assert(!lit.has(g.edges[1].id),'another occurrence of db cannot be upstream');
const graph=layout(g.edges,1220,lit,selected,true);
assert.equal(graph.nodes.size,5);
assert.equal(graph.columns.length,3);
assert.equal(graph.badges.size,3);
for(const n of graph.nodes.values()) assert(n.x>0 && n.x<graph.width && n.y>0 && n.y<graph.height);
const dense=model(Array.from({length:120},(_,i)=>row('A','target-'+i,1,'8080')));
const last=dense.edges.at(-1), map=layout(dense.edges,320,context(dense.edges,last),last,false);
assert(map.badges.has(last.id));
assert(map.height>=120*62 && map.width>320);
const slots=Array.from(map.badges.values()).sort((a,b)=>a-b);
assert(slots.every((v,i)=>!i||v-slots[i-1]>=27),'badges must not overlap');
assert.equal(model([]).edges.length,0);
const route=g.edges.filter(e=>lit.has(e.id));
const unpack=v=>JSON.parse(JSON.stringify(v));
assert.deepEqual(unpack(scopeOf(route)),{web:{"tcp|80":"1"},db:{"tcp|443":"2","tcp|22":"2"}});
const only=routeSteps(route);
only[1].port='443';
let restricted=customRoute(g.edges,only);
assert.deepEqual(unpack(scopeOf(restricted)),{web:{"tcp|80":"1"},db:{"tcp|443":"2"}});
assert.equal(restricted[1].sessions,120);
assert.equal(g.edges[2].ports.length,2,'customization must not mutate snapshot');
assert.throws(()=>customRoute(g.edges,[only[1],only[0]]),/connected/);
assert.throws(()=>customRoute(g.edges,[{...only[1],port:"1234"}]),/no longer/);
assert.throws(()=>customRoute(g.edges,[{src:"A",dst:"absent"}]),/missing/);

const all=serviceIndex(g.edges);
const match=matches(all,{query:'WEB DB',type:'host',port:'22, 443',min:'100'});
assert.deepEqual(match.map(i=>i.row.rk_p),['443']);
assert.deepEqual(matchingGraph(g.edges,match),route);
assert.equal(matches(all,{age:'0'}).length,0,'unknown age must not match');
assert.equal(matches(all,{to:'web',from:'a'}).length,1);
const big=model(Array.from({length:5000},(_,i)=>row('A','target-'+i,1,'8080')));
assert.equal(matches(serviceIndex(big.edges),{query:'target-4999'})[0].edge.dst,'target-4999');
const loop=model([row('a','b',1,'80'),row('b','a',2,'81')]);
assert.throws(()=>customRoute(loop.edges,routeSteps(loop.edges)),/revisiting/);
assert.throws(()=>validateProposal(routeSteps(loop.edges)),/revisiting/);
assert.throws(()=>validateProposal([{src:'a',dst:'b',port:'99999'}]),/port/);
assert.deepEqual(cveChoices(16).slice(0,14),cveChoices(12));
const proposed=validateProposal(parseOrder('A → web → absent'));
assert.deepEqual(assess(proposed,g.edges,0).gaps,[2]);
assert.equal(assess(proposed,g.edges,0).met,false);
const facts={network_count:1,port_class:'cve',listener_at:300,collected_at:500};
const measured=model([
  {...row('A','web',1,'80'),...facts},
  {...row('web','db',2,'443'),...facts},
  {...row('web','db',2,'443','22'),...facts,port_class:'local',network_count:0,exposure_count:4}
]).edges;
const pin=routeSteps(measured);
assert.equal(assess(pin,measured,-1).met,true);
pin[1].port='22';
assert.equal(assess(pin,measured,0).met,true);
assert.equal(assess(pin,measured,1).met,true);
assert.equal(assess(pin,measured,2).met,false);
assert.equal(assess(pin,measured,-1).met,false);
assert.equal(assess(pin,measured,1).count,1);
assert.throws(()=>assess(pin,measured,3),/requirement/);
pin[1].port='999';
assert.deepEqual(assess(pin,measured,0).gaps,[2]);
pin[1].port='';
measured[1].ports[0].listener_at=99999;
assert.equal(assess(pin,measured,-1).met,false);
assert.match(assess(pin,measured,-1).summary,/No evidence/);
const pair=parseOrder('a -> b');
const service={...row('a','b',1,'80'),...facts,exposure_count:1,n_ports:3};
const records=model([{...service,port_sessions:0},
    {...service,rk_p:'40',port_class:'local',network_count:0,port_sessions:6},
    {...service,rk_p:'40',port_protocol:'udp',listener_at:99999,port_sessions:3}]).edges;
assert.equal(assess(pair,records,0).open,1);
assert.equal(assess(pair,records,0).count,0,'zero-session and stale rows must not count');
assert.equal(customRoute(records,pair)[0].sessions,9);
pair[0].port='40';
assert.deepEqual(unpack(scopeOf(customRoute(records,pair))),{b:{'tcp|40':'1','udp|40':'1'}});
pair[0].port='80';
assert.deepEqual(assess(pair,records,0).gaps,[1]);
assert.throws(()=>validateProposal([{src:'a',dst:'b',port:0}]),/Any port/);
assert.deepEqual(unpack(scopeOf(model([row('src','__proto__',1,'22')]).edges)),
    JSON.parse('{"__proto__":{"tcp|22":"1"}}'));
assert.equal(scopeOf(g.edges).db['tcp|22'],'1,2');

""", str(client)], check=True)

# Builder data is independently paged and calculations use the full snapshot.
page = xml.find("search[@id='rk_build_page']/query").text
verify = xml.find("search[@id='rk_build_check']/query").text
check("riskability_routeports_lookup" in page and "riskability_routelisteners_lookup" in page
      and "$show" not in page and "start+10" in page and "receipt" in page,
      "builder choices must include services outside the map")
check("$build_check|s$" in verify and "head 5001" in verify and "receipt" in verify,
      "checks are bounded and tied to the submitted proposal")
check('rk_nonremote==1' in find and '$review_context|s$' in find and 'rk_rank==3' in find
      and 'riskability_route_bindings' in find and 'protocol AS port_protocol' in chain,
      "exclude local findings by default and scope service evidence by protocol")
project = ss.split('[Riskability - summarize subnet evidence]')[1].split('dispatch.earliest_time')[0]
check('riskability_cvss_reach' in project and 'riskability_route_bindings' in project
      and 'where rk_rank==3' in project, 'subnet rule uses the same exposure exclusions')
subprocess.run(['node', str(Path(__file__).with_name('test_route_builder.js'))], check=True)

if fails:
    for f in fails:
        print('FAIL', f)
    sys.exit(1)
print('ok: routes view, chain chart and grading macros')
