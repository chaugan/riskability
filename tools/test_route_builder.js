/* Exercise the shipped dialog and its asynchronous search responses without Splunk Web. */
'use strict';
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const path = require('node:path');
class Events {
    constructor() {this.handlers={};}
    on(name,cb) {(this.handlers[name] ||= []).push(cb);}
    off(name,cb) {this.handlers[name]=this.handlers[name].filter(x=>x!==cb);}
    fire(name,value) {(this.handlers[name]||[]).slice().forEach(fn=>fn(value));}
}
class Element extends Events {
    constructor(tag) {
        super();
        Object.assign(this,{tag,children:[],dataset:{},style:{},value:'',classList:{toggle(){},add(){}},
            validity:{},clientWidth:1000,clientHeight:450,isConnected:true,textContent:''});
    }
    appendChild(n) {this.children.push(n);return n;}
    setAttribute(k,v) {this[k]=v;}
    addEventListener(name,fn) {this.on(name,fn);}
    replaceChildren() {this.children=[];}
    querySelector() {return null;}
    remove() {this.isConnected=false;}
    showModal() {this.open=true;}
    close() {this.open=false;this.fire('close');}
    focus() {}
    scrollIntoView() {}
    contains() {return false;}
}
class Manager extends Events {
    constructor() {
        super();
        this.results=new Events();
        this.results.hasData=()=>!!this.rows;
        this.results.data=()=>this.rows;
        this.values={};
    }
    data() {return this.results;}
    set(k,v) {if (typeof k==='string') this.values[k]=v;else Object.assign(this.values,k);}
    get(k) {return this.values[k];}
    unset(k) {delete this.values[k];}
    deliver(list) {
        const fields=Object.keys(list[0]);
        this.rows={fields,rows:list.map(row=>fields.map(k=>row[k]))};
        this.results.fire('data');
    }
}
const root=new Element('div');
const document={
    body:new Element('body'),getElementById:id=>id==='rk-routes'?root:null,
    createElement:t=>new Element(t), createElementNS:(_,t)=>new Element(t),
    addEventListener(){},querySelector(){return null;}
};
const components={},get=k=>components[k] ||= new Manager();
const js=path.join(__dirname,'../app/riskability/appserver/static/riskability_routes.js');
const stored=new Map();
vm.runInNewContext(fs.readFileSync(js,'utf8'),{
    document,window:{addEventListener(){},Splunk:{util:{getConfigValue:()=> 'tester'}}},
    localStorage:{getItem:key=>stored.get(key),setItem:(key,value)=>stored.set(key,value)},
    location:{pathname:'/routes'},URL,setTimeout,clearTimeout,
    require:(_,init)=>init({Components:{get}})
});
function nodes(n) {return [n,...n.children.flatMap(nodes)];}
function click(n,label) {
    const b=nodes(n).find(o=>o.tag==='button' && o.title===label);
    assert.ok(b && !b.disabled,'Enabled button '+label);
    b.fire('click');
}
function token(name) {return JSON.parse(get('submitted').get(name));}
const check=get('rk_build_check'),page=get('rk_build_page');
const row=(src,dst,hop,port)=>({src,dst,hop,rk_p:port,port,src_kind:'host',port_protocol:'tcp',
    rk_class:'local',port_class:'local',exposure_count:1,network_count:0,port_sessions:3,
    sessions:3,listener_at:100,collected_at:100,n_ports:1,receipt:''});
get('rk_route_map').deliver([row('a','b',1,'445')]);
click(root,'Build route');
const box=document.body.children.at(-1),inventory=get('rk_build_nodes');
const apply='Check this route against the full snapshot';
function present(node,category='Host') {
    inventory.deliver([{node,category,total:1,receipt:token('build_nodes').receipt}]);
}
assert.equal(token('build_nodes').entries,1);
assert.equal(get('submitted').get('build_page'),undefined);
present('192.0.2.0/24','Entry network');
click(box,'Start at 192.0.2.0/24');
assert.equal(token('build_nodes').entries,0);
assert.ok(nodes(box).find(n=>n.title===apply).disabled);
assert.ok(nodes(box).find(n=>n.title==='Save in this browser').disabled);
present('a');
click(box,'Add host a');
assert.ok(nodes(box).find(n=>n.title==='Add before').disabled);
assert.ok(nodes(box).find(n=>n['aria-label']==='Port at hop 1').disabled);
assert.deepEqual(token('build_nodes').used,{'192.0.2.0/24':1,a:1});
present('b');
click(box,'Add host b');
click(box,apply);
assert.deepEqual(token('build_check').pairs,{'192.0.2.0/24':{dst:'a',hop:1},a:{dst:'b',hop:2}});
check.deliver([{empty:1,receipt:token('build_check').receipt}]);
assert.ok(nodes(box).some(n=>/Missing traffic at hop 1, 2/.test(n.textContent)));
click(box,'Remove hop 2');
click(box,'Remove hop 1');
assert.deepEqual(token('build_nodes').used,{'192.0.2.0/24':1});
click(box,'Choose connections by service');
assert.equal(token('build_page').anchor,'192.0.2.0/24');
click(box,'Choose hosts and networks');
click(box,'Remove all steps');
const subnet=nodes(box).find(n=>n.className==='rrx-subnet').children[1];
const search=nodes(box).find(n=>n.className==='rrx-query').children[1];
function submitSubnet(value) {
    subnet.value=value;subnet.oninput();
    search.onkeydown({key:'Enter',preventDefault(){}});
}
submitSubnet('192.0.2.1');
assert.equal(token('build_nodes').subnet,'192.0.2.1/32');
submitSubnet('2001:db8::/64');
assert.equal(token('build_nodes').subnet,'2001:db8::/64');
submitSubnet('2001:db8::/129');
assert.ok(nodes(box).some(n=>/valid IPv4/.test(n.textContent)));
click(box,'Clear search and filters');
present('a');
click(box,'Start at a');
present('b');
click(box,'Add host b');
click(box,'Add before');
assert.equal(token('build_nodes').entries,1);
present('x');
click(box,'Add host x');
click(box,apply);
assert.deepEqual(token('build_check').pairs,{x:{dst:'a',hop:1},a:{dst:'b',hop:2}});
click(box,'Remove all steps');
const outdated=token('build_nodes').receipt;
click(box,'Choose connections by service');
inventory.deliver([{node:'old',category:'Host',total:1,receipt:outdated}]);
assert.ok(!nodes(box).some(n=>n.title==='Start at old'));
const first=token('build_page');
assert.equal(first.direction,'first');
const rule=nodes(box).find(n=>n.className==='rrx-minimum').children[1];
rule.value='-1';rule.onchange();
click(box,'Start with inspected connection');
const after=token('build_page');
assert.equal(after.direction,'after');
assert.equal(after.anchor,'b');
assert.equal(rule.value,'-1');
const item={src:'b',dst:'c',port:'81',total:1};
page.deliver([{...item,receipt:first.receipt}]);
assert.ok(!nodes(box).some(n=>n.title==='Add b to c 81'),'ignore stale page');
page.deliver([{...item,receipt:after.receipt}]);
click(box,'Add b to c 81');
click(box,apply);
let request=token('build_check');
assert.deepEqual(request.pairs,{a:{dst:'b',hop:1},b:{dst:'c',hop:2}});
check.deliver([{...row('a','b',1,'445'),receipt:request.receipt}]);
assert.ok(box.open && nodes(box).some(n=>/Missing traffic at hop 2/.test(n.textContent)));
const second=nodes(box).find(n=>n['aria-label']==='Port at hop 2');
assert.equal(second.value,'81');
click(box,'Any port at hop 2');
assert.ok(second.disabled && !second.value);
assert.ok(!nodes(box).some(n=>/Missing traffic/.test(n.textContent)));
assert.equal(nodes(box).find(n=>n.title==='Any port at hop 2')['aria-pressed'],'true');
click(box,'Specific port at hop 2');
assert.equal(second.value,'81');
second.value='';second.oninput();
click(box,apply);
assert.ok(nodes(box).some(n=>/at hop 2 or choose Any port/.test(n.textContent)));
second.value='82';second.oninput();
click(box,apply);
request=token('build_check');
check.deliver([{...row('a','b',1,'445'),receipt:request.receipt},row('b','c',2,'82')]);
assert.ok(!box.open);
assert.ok(nodes(root).some(n=>/requirement not met.*0 of 2/.test(n['aria-label'])));
click(root,'Review route findings');
assert.deepEqual(token('route_scope'),{b:{'tcp|445':'1'},c:{'tcp|82':'2'}});
click(root,'Edit route');
const edit=document.body.children.at(-1);
assert.equal(nodes(edit).find(n=>n.className==='rrx-minimum').children[1].value,'-1');
assert.equal(nodes(edit).find(n=>n['aria-label']==='Port at hop 1').value,'445');
const optional=nodes(edit).find(n=>n.className==='rrx-minimum').children[1];
optional.value='0';optional.onchange();
const mixed=[{...row('a','b',1,'445'),n_ports:2},{...row('a','b',1,'77'),n_ports:2,port_class:'cve',network_count:1},
    {...row('b','c',2,'83'),n_ports:2},{...row('b','c',2,'84'),n_ports:2,port_class:'cve',network_count:1}];
function respond(receipt) {check.deliver(mixed.map(r=>({...r,receipt})));}
click(edit,apply);
respond(token('build_check').receipt);
assert.ok(nodes(edit).some(n=>/Other ports have traffic/.test(n.textContent)));
click(edit,apply);
const late=token('build_check').receipt;
click(edit,'Any port at hop 2');
respond(late);
assert.ok(edit.open && !nodes(edit).some(n=>/Missing traffic/.test(n.textContent)));
click(edit,apply);
respond(token('build_check').receipt);
assert.ok(!edit.open);
assert.ok(nodes(root).some(n=>/Traffic observed on 2 of 2.*1 of 2 with network exposure.*Verify patch status at hop 2/.test(n['aria-label'])));
const metrics=nodes(root).find(n=>n.className==='rr-evidence');
assert.deepEqual(metrics.children.map(n=>n.children[1].textContent),['2 of 2 hops','2 of 2 hops','1 of 2 hops','Not established']);
assert.ok(nodes(root).some(n=>n.className?.startsWith('rr-badge') && n.children[0].textContent==='Any port'));
click(root,'TCP 84 · unknown listener');
click(root,'Review route findings');
assert.deepEqual(token('route_scope'),{b:{'tcp|445':'1'},c:{'tcp|83':'2','tcp|84':'2'}});
click(root,'Edit route');
const again=document.body.children.at(-1);
assert.equal(nodes(again).find(n=>n['aria-label']==='Port at hop 1').value,'445');
assert.ok(nodes(again).find(n=>n['aria-label']==='Port at hop 2').disabled);
nodes(again).find(n=>n['aria-label']==='Route name').value='Mixed';
click(again,'Save in this browser');
assert.deepEqual(JSON.parse([...stored.values()][0])[0].steps.map(s=>s.port),['445','']);
click(again,'Remove all steps');
const saved=nodes(again).find(n=>n['aria-label']==='Saved routes');
saved.value='0';saved.onchange();
click(again,'Load selection');
assert.equal(nodes(again).find(n=>n['aria-label']==='Port at hop 1').value,'445');
assert.ok(nodes(again).find(n=>n['aria-label']==='Port at hop 2').disabled);
const target=nodes(again).find(n=>n.className==='rrx-subnet').children[1];
const destination=get('rk_build_destination');
const outcome=nodes(again).find(n=>n.className==='rrx-outcome');
target.value='192.0.2.0/24';
click(again,'Use whole subnet');
assert.ok(!nodes(again).some(n=>n.title==='Specific port at hop 3'));
click(again,apply);
assert.deepEqual(token('build_check').pairs,{a:{dst:'b',hop:1},b:{dst:'c',hop:2}});
check.deliver([{...row('a','b',1,'445'),collected_at:100,receipt:token('build_check').receipt}]);
assert.equal(token('build_destination').origin,'c');
assert.equal(token('build_destination').target,'192.0.2.0/24');
const response={observed:3,exposed:1,unattributed:1,captured:100,through:100};
destination.deliver([{...response,receipt:token('build_destination').receipt}]);
assert.ok(!outcome.hidden && nodes(outcome).some(n=>/Missing traffic at hop 2/.test(n.textContent)));
assert.ok(nodes(outcome).some(n=>/1 of 3 hops/.test(n.textContent)));
click(again,'Remove hop 3');
assert.ok(outcome.hidden);
click(again,'Remove all steps');
const paste=nodes(again).find(n=>n['aria-label']==='Paste host sequence');
paste.value='a, 192.0.2.0/24, b';
click(again,'Check sequence on this map');
assert.ok(nodes(again).some(n=>/intermediate hop/.test(n.textContent)));
paste.value='a, 192.0.2.0/24';
click(again,'Check sequence on this map');
click(again,apply);
const obsolete=token('build_destination').receipt;
click(again,'Remove hop 1');
destination.deliver([{...response,receipt:obsolete}]);
assert.ok(outcome.hidden);
click(again,'Use whole subnet');
click(again,apply);
destination.deliver([{...response,receipt:token('build_destination').receipt}]);
assert.ok(nodes(outcome).some(n=>/Traffic observed at every hop/.test(n.textContent)));
click(again,apply);
destination.deliver([{...response,observed:0,unattributed:0,exposed:0,receipt:token('build_destination').receipt}]);
assert.ok(nodes(outcome).some(n=>/Missing traffic at hop 1/.test(n.textContent)));
click(again,apply);
destination.deliver([{problem:'No verified source address',receipt:token('build_destination').receipt}]);
assert.ok(outcome.hidden && nodes(again).some(n=>/No verified source/.test(n.textContent)));
click(again,'Remove all steps');
console.log('Route editor checks passed');
