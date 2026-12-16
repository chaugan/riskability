/* Only the bounded administrative receipt search feeds this dashboard.
 * A service publication and its projection must cover the same window. */
(function () {
    'use strict';
    var labels={refresh:'Service snapshot',project:'IP pair projection',capture:'Hourly capture',
        backfill:'History backfill',repair:'Manual repair',verify:'Acceleration check'};
    var colors={refresh:'#65bce9',project:'#58d0b1',capture:'#b9a2ef',backfill:'#efb661',repair:'#e88e87',verify:'#9ebad0'};
    function has(v) {return v!==undefined && v!==null && v!=='' && Number.isFinite(+v);}
    function num(v) {return has(v)?Number(v).toLocaleString('en-US'):'—';}
    function bytes(n) {
        if (!has(n)) return '—';
        var i=Math.min(3,Math.max(0,Math.floor(Math.log2(Math.max(1,+n))/10)));
        return num(+((+n)/Math.pow(1024,i)).toFixed(2))+' '+['B','KiB','MiB','GiB'][i];
    }
    function date(v) {return +v>0?new Date(v*1000).toISOString().slice(5,16).replace('T',' ')+' UTC':'—';}
    function age(s) {
        if (!Number.isFinite(s)) return '—';
        return s<60?'under 1 min':s<3600?Math.floor(s/60)+' min':Math.floor(s/3600)+'h '+Math.floor(s%3600/60)+'m';
    }
    function signal(r) {
        if (r.state==='failed') return ['bad','Failed'];
        if (r.state==='incomplete') return ['warn','Incomplete history'];
        if (r.job==='backfill' && +r.missing>0) return ['warn','Filling history'];
        if (r.coverage==='lagging') return ['warn','Acceleration behind'];
        if (r.coverage==='changed') return ['warn','Counts changed'];
        return r.state==='complete'?['good','Complete']:['warn','Unknown'];
    }
    function report(rows, now) {
        var recent=rows.slice().sort(function(a,b){return b.started-a.started;});
        if (!recent.length) return null;
        var context=recent.find(function(r){return r.job!=='verify';})||recent[0];
        var active=recent.filter(function(r){return r.config===context.config;});
        function done(job) {return active.find(function(r){return r.job===job && r.state==='complete';});}
        var service=done('refresh'),pair=done('project'),current=context;
        var latest=active.filter(function(r,i,a){return a.findIndex(function(v){return v.job===r.job;})===i;});
        var failed=latest.find(function(r){return r.state==='failed';});
        var match=service && pair && +pair.end===+service.end;
        var state=failed?['bad',labels[failed.job]+' failed']:
            latest.some(function(r){return r.state==='incomplete';})?['warn','Incomplete history']:
            !service?['warn','Awaiting publication']:
            now-service.started>7200?['bad','Snapshot overdue']:
            !match?['warn','Awaiting matching projection']:
            !+service.records?['warn','No traffic in window']:
            ['good','Snapshot ready'];
        return {service:service,pair:match?pair:null,active:active,current:current,state:state,
            check:active.find(function(r){return has(r.model_events) && has(r.summarized_events);}),
            gap:latest.find(function(r){return has(r.missing);}),failed:failed};
    }
    if (typeof document==='undefined') {
        module.exports={report:report,signal:signal,bytes:bytes};return;
    }
    function el(parent,tag,cls,text) {
        var n=document.createElement(tag);
        if(cls) n.className=cls;
        if(text!==undefined) n.textContent=text;
        parent.appendChild(n);return n;
    }
    function svg(parent,tag,attrs) {
        var n=document.createElementNS('http://www.w3.org/2000/svg',tag);
        Object.keys(attrs).forEach(function(k){n.setAttribute(k,attrs[k]);});
        parent.appendChild(n);return n;
    }
    function join(parent,color,m) {
        var s=svg(parent,'svg',{viewBox:'0 0 94 78',preserveAspectRatio:'none','aria-hidden':'true','class':'rc-join'});
        for(var i=-4;i<=4;i++) {
            var a=39+i*8,b=39+i*m;
            svg(s,'path',{d:'M0 '+a+' C40 '+a+' 44 '+b+' 88 '+b,fill:'none',stroke:color,'stroke-opacity':0.76-Math.abs(i)*0.1,'stroke-width':1.4});
        }
        svg(s,'path',{d:'M80 34 L89 39 L80 44',stroke:color,fill:'none','stroke-width':2});
    }
    function badge(parent,v) {el(parent,'span','rc-badge rc-'+v[0],v[1]);}
    function note(parent,v) {el(parent,'p','rk-help-note',v);}
    function metric(p,title,value,sub,color) {
        var n=el(p,'div','rc-metric');
        el(n,'span','',title);
        el(n,'strong','',num(value)).style.color=color;
        el(n,'small','',sub);
    }
    function meter(p,value,color) {
        var line=el(p,'div','rc-meter');
        var bar=el(line,'div');
        bar.style.backgroundColor=color;
        bar.style.width=Math.max(0,Math.min(100,value*100))+'%';
    }
    function summary(node,m,now) {
        node.replaceChildren();
        var r=m.service||{},p=m.pair||{},c=m.current;
        var main=el(node,'div','rc-main');
        var pub=el(main,'section','rc-pub'), title=el(pub,'div','rc-line');
        el(title,'h3','','Traffic in the latest snapshot');
        el(title,'span','rc-sub',m.service?'Published '+age(now-r.finished)+' ago':'No publication');
        var flow=el(pub,'div','rc-flow');
        metric(flow,'Permitted events',r.sessions,(c.lookback_days||'—')+' day window','#f2f5f7');
        join(flow,colors.refresh,1.3);
        metric(flow,'Service groups',r.records,+r.records?num(+(r.sessions/r.records).toFixed(1))+' events per group':'Source, service and time',colors.refresh);
        join(flow,colors.project,3);
        metric(flow,'IP pair records',p.records,m.pair?num(p.skipped)+' observations excluded':'Awaiting projection',colors.project);
        var times=el(pub,'div','rc-stamps');
        [['Latest traffic',date(r.latest)],['Window through',date(r.end)]].forEach(function(t){
            var n=el(times,'div');el(n,'span','',t[0]);el(n,'b','',t[1]);
        });
        if(m.service && +r.encoded>=.8*1073741824 || m.pair && +p.encoded>=.8*1073741824)
            el(pub,'p','rc-warn','A publication uses at least 80% of its encoded storage limit.');
        if (m.failed) el(pub,'p','rc-bad',m.failed.message||'Inspect the failed search in Splunk.');
        if (m.gap && +m.gap.missing) el(pub,'p','rc-warn',num(m.gap.missing)+' hours missing at last check. '+(m.gap.message||'Backfill runs four times an hour.'));
        note(pub,'Each service group combines events for the same source, destination, port and protocol. A pair can appear in more than one compressed block.');
        var panel=el(main,'section','rc-accel'),compare=m.check;
        el(panel,'h3','',compare && compare.job==='verify'?'Last acceleration check':'Model acceleration');
        if (compare) {
            var full=+compare.model_events,fast=+compare.summarized_events;
            var ratio=full?fast/full:0;
            var v=el(panel,'div','rc-line');
            el(v,'strong','',full?num(+(ratio*100).toFixed(2))+'%':'—');
            badge(v,compare.coverage==='quiet'?['neutral','Quiet interval']:compare.coverage==='aligned'?['good','Counts agree']:signal(compare));
            meter(panel,ratio,ratio===1?colors.project:'#efb661');
            el(panel,'div','rc-sub',num(fast)+' summarized · '+num(full)+' including fallback');
            el(panel,'div','rc-sub',num((compare.end-compare.begin)/3600)+'h ending '+date(compare.end));
            if(compare.job==='verify') {
                el(panel,'div','rc-model',compare.message);
                el(panel,'div','rc-sub',c.source==='index'?'Separate check · collector still uses the raw index':'Manually requested comparison');
            }
            note(panel,'Counts can differ during ingestion. Matching counts do not prove all network devices reported.');
        } else {
            var using=c.source==='datamodel';
            badge(panel,['neutral',using?'Data model':'Raw index']);
            el(panel,'p','',using?'No comparison has been recorded for this configuration.':'Direct index collection needs no CIM add-on or model acceleration.');
            if (using) note(panel,'Incremental model collection compares summary counts with the same interval including unsummarized events.');
            var link=el(panel,'a','','Review collection settings ↗');link.href='riskability_firewall';
        }
    }
    function stage(parent,k) {
        var n=el(parent,'span','rc-stage');
        el(n,'i').style.backgroundColor=colors[k]||'#98a5b2';
        el(n,'span','',labels[k]||k);
    }
    function trend(box,valid,field,peak,hours,now,fmt) {
        // Keep real gaps blank. One time bin per minute, hour, or 4 hours.
        var span=hours===1?60:hours===24?3600:14400;
        var count=hours*3600/span+1, right=Math.floor(now/span)*span+span, left=right-count*span;
        var bins=Array.from({length:count},function(){return {};});
        valid.forEach(function(r){
            var i=Math.floor((+r.started-left)/span);
            if(i<0||i>=count)return;
            var old=bins[i][r.job];
            if(!old||+r[field]>+old[field])bins[i][r.job]=r;
        });
        var binsUsed=bins.filter(function(b){return Object.keys(b).length;}).length;
        if(binsUsed<2) return;
        var chart=el(box,'div','rc-history-plot');
        var scale=peak||1;
        var s=svg(chart,'svg',{viewBox:'0 0 600 65',preserveAspectRatio:'none',
            role:'img','aria-label':'Peak per '+(span===60?'minute':span===3600?'hour':'four hours')+
                ' across '+binsUsed+' intervals. Individual measurements are in Job details.'});
        [8,34,60].forEach(function(y){
            svg(s,'line',{x1:0,x2:600,y1:y,y2:y,stroke:'#38434d','stroke-width':1});
        });
        var w=600/count;
        bins.forEach(function(b,i){
            var jobs=Object.keys(labels).filter(function(k){return b[k];});
            jobs.forEach(function(k,j){
                var value=+b[k][field],h=Math.max(2,value/scale*53);
                var rect=svg(s,'rect',{x:i*w+w*.1+j*w*.8/jobs.length,y:60-h,
                    height:h,width:Math.max(1,w*.8/jobs.length-1),fill:colors[k]});
                svg(rect,'title',{}).textContent=date(left+span*i)+' · '+labels[k]+' · '+fmt(value);
            });
        });
        var axis=el(chart,'div','rc-line rc-sub');
        el(axis,'span','',date(left));el(axis,'span','',span===60?'Minute peaks':span===3600?'Hourly peaks':'4-hour peaks');el(axis,'span','','Now');
    }
    function charts(node,rows,hours,now) {
        node.replaceChildren();
        var stages=Object.keys(labels).filter(function(k){return rows.some(function(r){return r.job===k;});});
        var size=el(node,'section'),time=el(node,'section');
        el(size,'h3','','Encoded storage per snapshot');
        el(time,'h3','','Job duration');
        [size,time].forEach(function(box){
            var storage=box===size,field=storage?'encoded':'elapsed';
            var valid=rows.filter(function(r){return Object.prototype.hasOwnProperty.call(labels,r.job) && r.job!=='verify' && has(r[field]) && (!storage || r.state==='complete');});
            if(!valid.length){el(box,'p','rc-sub','No measurements in this period.');return;}
            var peak=Math.max.apply(null,valid.map(function(r){return +r[field];}));
            el(box,'div','rc-sub',storage?'Latest size compared with peak size in this period':'Latest run compared with the slowest run in this period');
            var fmt=storage?bytes:function(x){return num(+x)+' s';};
            stages.forEach(function(k){
                var values=valid.filter(function(r){return r.job===k;});
                if(!values.length)return;
                var last=+values[0][field],max=Math.max.apply(null,values.map(function(r){return +r[field];}));
                var n=el(box,'div','rc-bars');stage(n,k);
                var track=el(n,'div','rc-track');
                var scale=peak||1;
                el(track,'div','rc-peak').style.width=(100*max/scale)+'%';
                var b=el(track,'div','rc-latest');b.style.backgroundColor=colors[k];b.style.width=(100*last/scale)+'%';
                el(n,'b','',fmt(last));
                el(n,'small','',fmt(max)+' peak');
                if(storage){
                    var fraction=last/1073741824;
                    var pct=last && fraction<0.0001?'<0.01%':num(+(fraction*100).toFixed(2))+'%';
                    el(n,'span','rc-budget',pct+' of 1 GiB · '+num(values[0].blocks)+' of 65,536 blocks');
                }
            });
            trend(box,valid,field,peak,hours,now,fmt);
            note(box,storage?'Each snapshot allows 1 GiB and 65,536 blocks. Retained generations and replicas use additional disk.':'Duration covers collection or projection inside the command. Splunk queue time and upstream searches are separate.');
        });
    }
    function start(mvc) {
        function id(s){return document.getElementById('rc-'+s);}
        var manager=mvc.Components.get('rk_capacity');
        if(!manager||!id('summary'))return;
        var data=manager.data('results',{count:0,output_mode:'json_rows'});
        var model,now,hours=24,page=0,limit=10;
        Object.keys(labels).forEach(function(k){el(id('stage'),'option','',labels[k]).value=k;});
        function history() {
            if(!model)return;
            var recent=model.active.filter(function(r){return now-r.started<=hours*3600;});
            charts(id('charts'),recent,hours,now);
            var view=recent.filter(function(r){
                return (!id('stage').value || id('stage').value===r.job) && (!id('problems').checked || signal(r)[0]!=='good');
            });
            page=Math.max(0,Math.min(page,Math.ceil(view.length/limit)-1));
            var host=id('table');host.replaceChildren();
            if(view.length) {
                var t=el(host,'table');t.setAttribute('aria-label','Collection jobs, newest first');
                var head=el(el(t,'thead'),'tr');
                ['Stage','Result','Finished (UTC)','Duration','Records','Blocks','Encoded','Details'].forEach(function(h){el(head,'th','',h).scope='col';});
                var body=el(t,'tbody');
                view.slice(page*limit,(page+1)*limit).forEach(function(r){
                    var tr=el(body,'tr');stage(el(tr,'td'),r.job);badge(el(tr,'td'),signal(r));
                    [date(r.finished).replace(' UTC',''),num(r.elapsed)+' s',num(r.records),num(r.blocks),bytes(r.encoded)].forEach(function(v){el(tr,'td','',v);});
                    var details=r.message || (has(r.missing)?num(r.missing)+' missing hours before run':
                        has(r.model_events)?num(r.summarized_events)+' of '+num(r.model_events)+' summarized':
                        has(r.sessions)?num(r.sessions)+' events':has(r.skipped)?num(r.skipped)+' excluded':r.hours?num(r.hours)+' hours':'—');
                    el(tr,'td','',details);
                });
            } else el(host,'p','rc-sub','No jobs match these filters.');
            id('count').textContent=view.length?(page*limit+1)+'–'+Math.min(view.length,(page+1)*limit)+' of '+num(view.length):'0 jobs';
            id('prev').disabled=!page;id('next').disabled=(page+1)*limit>=view.length;
        }
        id('prev').onclick=function(){page--;history();};
        id('next').onclick=function(){page++;history();};
        id('stage').onchange=id('problems').onchange=function(){page=0;history();};
        id('reload').onclick=function(){manager.startSearch();};
        var ranges=Array.from(document.querySelectorAll('#rk-capacity [data-hours]'));
        ranges.forEach(function(b){b.onclick=function(){
            hours=+b.dataset.hours;page=0;
            ranges.forEach(function(n){n.setAttribute('aria-pressed',String(n===b));});history();
        };});
        function render(rows) {
            id('error').hidden=true;id('reload').disabled=false;
            now=rows.length?+rows[0].asof:Date.now()/1000;
            var next=report(rows,now);
            if(!model || !next || model.current.config!==next.current.config)page=0;
            model=next;
            id('history').hidden=!model;id('state').replaceChildren();
            if(!model){
                id('source').textContent='';id('summary').replaceChildren();
                badge(id('state'),['neutral','Waiting for first collection']);
                el(id('summary'),'p','rc-sub','Check the scheduled compact permitted traffic job and the selected firewall source.');
                return;
            }
            badge(id('state'),model.state);
            var c=model.current;
            id('source').textContent=(c.source==='datamodel'?'Data model':'Index')+' · '+(c.collection_mode==='incremental'?'Incremental':'Snapshot')+' · '+c.lookback_days+' days · Checked '+date(now);
            summary(id('summary'),model,now);history();
        }
        function receive(){
            if(!data.hasData())return;
            var d=data.data();
            if(!d || !d.rows)return;
            render(d.rows.map(function(row){
                var r={};d.fields.forEach(function(k,i){r[k]=row[i];});return r;
            }));
        }
        manager.on('search:start',function(){id('reload').disabled=true;});
        manager.on('search:done',function(evt){
            id('reload').disabled=false;
            if(evt.content && +evt.content.resultCount===0)render([]);
        });
        manager.on('search:error search:fail search:cancelled',function(){
            id('reload').disabled=false;id('error').hidden=false;
            id('error').textContent='Could not refresh job history. Any displayed figures are from the previous check.';
        });
        data.on('data',receive);receive();
    }
    require(['splunkjs/mvc','splunkjs/mvc/simplexml/ready!'],start);
}());
