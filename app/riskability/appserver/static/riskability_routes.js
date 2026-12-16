/* Routes uses the same named columns as the post-process grid. No client-side
 * firewall scans, CVE grading or assumptions about a sequence of sessions. */
(function () {
    'use strict';
    var labels = {cve: 'Network exposure only', foothold: 'Conditional', unrated: 'Unrated',
        local: 'Other traffic', permitted: 'Other traffic', unmapped: 'Unknown listener'};
    var icons = {
        network: 'M12 9v5M5 17v-3h14v3M9 3h6v6H9zM2 17h6v5H2zM16 17h6v5h-6z',
        host: 'M3 4h18v7H3zM3 14h18v7H3zM6 7.5h2M6 17.5h2',
        focus: 'M3 9V3h6M15 3h6v6M21 15v6h-6M9 21H3v-6M8 12a4 4 0 1 0 8 0 4 4 0 0 0-8 0',
        expand: 'M9 3H3v6M15 3h6v6M3 15v6h6M21 15v6h-6',
        prev: 'M15 5l-7 7 7 7', next: 'M9 5l7 7-7 7',
        pulse: 'M2 12h5l3-9 4 18 3-9h5', arrow: 'M4 12h16M14 6l6 6-6 6',
        clock: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M12 7v5l3 2'
    };
    function el(parent, tag, cls, text) {
        var n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text !== undefined) n.textContent = text;
        parent.appendChild(n);
        return n;
    }
    function svg(parent, name, attrs) {
        var n = document.createElementNS('http://www.w3.org/2000/svg', name);
        Object.keys(attrs).forEach(function (k) { n.setAttribute(k, attrs[k]); });
        parent.appendChild(n);
        return n;
    }
    function icon(parent, name) {
        var n = svg(parent, 'svg', {viewBox:'0 0 24 24',width:18,height:18,fill:'none',stroke:'currentColor',
            'stroke-width':1.7,'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':true});
        svg(n, 'path', {d:icons[name]});
    }
    function button(parent, cls, title, action, glyph, caption) {
        var b = el(parent, 'button', cls);
        b.type = 'button';
        b.title = title;
        b.setAttribute('aria-label', title);
        if (glyph) icon(b, glyph);
        if (caption) el(b, 'span', '', caption);
        b.addEventListener('click', action);
        return b;
    }
    function number(x) { return x === '' || x == null || !isFinite(+x) ? '—' : (+x).toLocaleString(); }
    function key(hop, name) { return JSON.stringify([hop, name]); }

    // One edge may have several services. Never attribute all its sessions,
    // protocol, timestamp or CVE classification to the selected port.
    function model(rows) {
        var pairs = new Map(), hosts = new Set(), entries = new Set();
        rows.forEach(function (r) {
            var h = +r.hop, id = key(r.src, r.dst);
            if (!r.src || !r.dst || !Number.isInteger(h) || h < 1 || h > 12 || !/^\d{1,5}$/.test(r.rk_p) ||
                    +r.rk_p < 1 || +r.rk_p > 65535) return;
            if (!pairs.has(id)) {
                pairs.set(id, {id:id, src:r.src, dst:r.dst, hop:h, from:key(h-1,r.src), to:key(h,r.dst),
                    type:r.src_kind, grade:r.rk_class, sessions:r.sessions, ports:[], primary:r.port});
                hosts.add(r.dst);
                if (r.src_kind === 'entry') entries.add(r.src);
            }
            pairs.get(id).ports.push(r);
        });
        var edges = Array.from(pairs.values());
        edges.forEach(function (e) {
            e.ports.sort(function (a,b) { return Number(b.rk_p===e.primary)-Number(a.rk_p===e.primary) || +a.rk_p - +b.rk_p; });
        });
        return {edges:edges, hosts:hosts.size, entries:entries.size,
            internal:edges.filter(function (e) { return e.type === 'host'; }).length};
    }

    // Highlight the *displayed* incoming evidence. A node at another depth
    // remains distinct, so a repeated hostname cannot introduce a shortcut.
    function context(edges, selected) {
        var active = new Set([selected.id]), before = new Set([selected.from]);
        for (var depth = selected.hop-1; depth > 0; depth--) {
            edges.forEach(function (e) {
                if (e.hop === depth && before.has(e.to)) { active.add(e.id); before.add(e.from); }
            });
        }
        return active;
    }

    function layout(edges, width, active, selected, focused) {
        var columns = [], nodes = new Map(), lanes = [];
        function node(id, name, col) {
            if (!nodes.has(id)) {
                var n = {id:id,name:name,col:col,links:[],incoming:[],active:false};
                if (!columns[col]) columns[col] = [];
                columns[col].push(n);
                nodes.set(id,n);
            }
            return nodes.get(id);
        }
        edges.forEach(function (e) {
            var a=node(e.from,e.src,e.hop-1), b=node(e.to,e.dst,e.hop);
            if (active.has(e.id)) a.active=b.active=true;
            a.links.push(e); b.links.push(e); b.incoming.push(e);
            if (!lanes[e.hop]) lanes[e.hop]=[];
            lanes[e.hop].push(e);
        });
        var count=columns.length, maxRows=Math.max.apply(null,columns.map(function (c) {return c ? c.length : 0;}).filter(Number.isFinite));
        var height=Math.max(focused ? 225 : 430, maxRows*83+61);
        var w=Math.max(width, 208+(count-1)*265);
        var pitch=(w-208)/(count-1), card=Math.min(196, Math.max(156,pitch-108));
        columns.forEach(function (col,i) {
            // Order by the mean vertical position of the incoming sources.
            col.forEach(function (n) {
                n.mean=n.incoming.reduce(function (s,e) { return s+nodes.get(e.from).y; },0)/(n.incoming.length||1);
            });
            col.sort(function (a,b) { return a.mean-b.mean || a.name.localeCompare(b.name); });
            col.forEach(function (n,j) {
                n.x=104+i*pitch;
                n.y=48+(height-60)*(j+.5)/col.length;
            });
        });
        // Give each port badge its own vertical slot. On dense maps the
        // selected link keeps its badge while all links retain a hit area.
        var badges = new Map();
        lanes.forEach(function (lane) {
            var used=[];
            lane.slice().sort(function (a,b) { return (b===selected)-(a===selected) || active.has(b.id)-active.has(a.id); })
                .forEach(function (e) {
                    var y=(nodes.get(e.from).y+nodes.get(e.to).y)/2;
                    for (var d=0; d<5; d++) {
                        var v=y+[0,29,-29,58,-58][d];
                        if (v>54 && v<height-15 && !used.some(function (u) {return Math.abs(u-v)<27;})) {
                            badges.set(e.id,v); used.push(v); break;
                        }
                    }
                });
        });
        return {nodes:nodes,columns:columns,height:height,width:w,card:card,badges:badges};
    }

    // Track exact host/port pairs, including each occurrence of a destination.
    // The finding search receives one escaped JSON value, never generated SPL.
    function scopeOf(edges) {
        var scope=Object.create(null);
        edges.forEach(function (e) {
            var ports=scope[e.dst] || (scope[e.dst]=Object.create(null));
            e.ports.forEach(function (p) {
                var socket=(p.port_protocol || 'unknown')+'|'+p.rk_p;
                var hops=new Set((ports[socket]||'').split(',').filter(Boolean));
                hops.add(String(e.hop));
                ports[socket]=Array.from(hops).join(',');
            });
        });
        return scope;
    }
    function inventorySubnet(value) {
        var text=value.trim();
        if (!text) return '';
        var parts=text.split('/'), ip=parts[0], v6=ip.includes(':'), bits=v6?128:32;
        if (parts.length>2 || (parts.length===2 && (!/^\d{1,3}$/.test(parts[1]) || +parts[1]>bits))) return null;
        if (v6) {
            if (!/^[\da-f:.]+$/i.test(ip)) return null;
            // The browser's URL parser validates compressed IPv6 without doing I/O.
            try {ip=new URL('https://['+ip+']/').hostname.slice(1,-1);} catch (err) {return null;}
        } else if (ip.split('.').length!==4 || ip.split('.').some(function (n) {
            return !/^(0|[1-9]\d{0,2})$/.test(n) || +n>255;
        })) return null;
        return ip+'/'+(parts.length===2?+parts[1]:bits);
    }
    function parseOrder(value) {
        var names=value.trim().split(/\s*(?:→|->|,|\r?\n)\s*/);
        if (names.length<2 || names.length>13 || names.some(function (s) {return !s || s.length>255;}))
            throw Error('Enter two to thirteen host names separated by arrows or commas.');
        if (new Set(names).size!==names.length) throw Error('A host cannot appear twice in the list.');
        return names.slice(1).map(function (dst,i) {return {src:names[i],dst:dst,port:''};});
    }
    function routeSteps(edges) {
        return edges.map(function (e) {return {src:e.src,dst:e.dst,port:e.only || ''};});
    }
    function customRoute(edges, steps) {
        var index=new Map(edges.map(function (e) {return [e.id,e];}));
        var seen=new Set(), previous=null;
        if (!Array.isArray(steps) || steps.length>12) throw Error('A route can include up to 12 connections.');
        return steps.map(function (s,i) {
            var e=index.get(key(s.src,s.dst));
            if (!e || e.ports.length!==Number(e.ports[0].n_ports || e.ports.length))
                throw Error(s.src+' → '+s.dst+' is missing or incomplete. Widen the dashboard filters or refresh the snapshot.');
            if (i===0) seen.add(e.src);
            if ((i && e.src!==previous) || seen.has(e.dst)) throw Error('Choose connected links without revisiting a host.');
            seen.add(e.dst); previous=e.dst;
            var ports=e.ports.filter(function (p) {return +p.port_sessions>0 && (!s.port || p.rk_p===s.port);});
            if (!ports.length) throw Error('Port '+s.port+' is no longer present on '+s.dst+'.');
            var grades=['cve','foothold','unrated','local','permitted','unmapped'];
            var grade=grades.find(function (value) {
                return ports.some(function (p) {return currentListener(p) && p.port_class===value &&
                    (value!=='cve' || +p.network_count>0);});
            });
            return Object.assign({},e,{hop:i+1,from:key(i,e.src),to:key(i+1,e.dst),ports:ports,
                primary:ports[0].rk_p,only:s.port||'',sessions:ports.reduce(function (sum,p) {return sum + Number(p.port_sessions);},0),
                grade:grade || 'unmapped'});
        });
    }
    function cveChoices(limit) {
        return [['0','No requirement'],['-1','Every hop']].concat(
            Array.from({length:limit},function (_,i) {return [String(i+1),'At least '+(i+1)+(i?' hops':' hop')];}));
    }
    function validateProposal(steps) {
        if (!Array.isArray(steps) || steps.length>12) throw Error('A route can include up to 12 connections.');
        var seen=new Set(), previous;
        return steps.map(function (s,i) {
            if (!s || [s.src,s.dst].some(function (n) {return typeof n!=='string' || !n.trim() || n.length>255 || /[\x00-\x1f]/.test(n);}))
                throw Error('Each connection needs a source and destination.');
            if (!i) seen.add(s.src);
            if (s.dst.includes('/')) {
                if (i!==steps.length-1) throw Error('Choose a host for each intermediate hop. A subnet can only start or end the route.');
                if (s.port) throw Error('The destination subnet requires Any port.');
                s={src:s.src,dst:destinationCIDR(s.dst)};
            }
            if ((i && s.src!==previous) || seen.has(s.dst)) throw Error('Choose connected links without revisiting a host.');
            seen.add(s.dst); previous=s.dst;
            var port=s.port==null?'':String(s.port);
            if (port && (!/^\d{1,5}$/.test(port) || +port<1 || +port>65535))
                throw Error('Enter a port from 1 to 65535 at hop '+(i+1)+' or choose Any port.');
            return {src:s.src,dst:s.dst,port:port?String(+port):''};
        });
    }
    function destinationCIDR(value) {
        var subnet=inventorySubnet(value);
        if (!subnet || !value.includes('/') || subnet.endsWith('/0'))
            throw Error('Enter a destination CIDR in Subnet or IP, for example 192.0.2.0/24. Prefix /0 is unsupported.');
        return subnet;
    }
    function currentListener(p) {
        return +p.listener_at>0 && +p.collected_at>0 && Math.abs(+p.listener_at-Number(p.collected_at))<=7200;
    }
    // A check only evaluates the supplied sequence. A missing pair or a
    // missing pinned service must never turn into an alternative connection.
    function assess(steps, edges, minimum) {
        steps=validateProposal(steps);
        if (!steps.length || !Number.isInteger(minimum) || minimum < -1 || minimum > steps.length)
            throw Error('Choose a requirement within the proposed route length.');
        var byId=new Map(edges.map(function (e) {return [e.id,e];}));
        var required=minimum===-1?steps.length:minimum, gaps=[], open=0;
        var networkHops=[];
        var details=steps.map(function (s,i) {
            var edge=byId.get(key(s.src,s.dst));
            var observed=edge?edge.ports.filter(function (p) {return +p.port_sessions>0;}):[];
            var ports=observed.filter(function (p) {return !s.port || p.rk_p===s.port;});
            if (!ports.length) {
                gaps.push(i+1);
                return 'No traffic observed on '+(s.port?'port '+s.port:'any port')+
                    (observed.length?'. Other ports have traffic. Choose Any port to include them.':'');
            }
            var linked=ports.filter(currentListener);
            var network=linked.some(function (p) {return p.port_class==='cve' && +p.network_count>0;});
            var finding=network || linked.some(function (p) {return +p.exposure_count>0;});
            if (finding) open++;
            var nPorts=new Set(ports.map(function (p) {return p.rk_p;})).size;
            var traffic='Traffic observed on '+(s.port?'port '+s.port:nPorts+(nPorts===1?' port':' ports'));
            if (network) {
                networkHops.push(i+1);
                return traffic+' · Open network exposure CVE. Verify patch status.';
            }
            if (finding) return traffic+' · Open CVEs, no qualifying network exposure';
            return traffic+(linked.length<ports.length?' · Listener evidence incomplete':' · No open listener CVEs recorded');
        });
        var count=networkHops.length, met=!gaps.length && count>=required;
        var summary='Traffic observed on '+(steps.length-gaps.length)+' of '+steps.length+' hops. '+
            (gaps.length?'Missing traffic at hop '+gaps.join(', ')+'. ':'')+
            (required && !gaps.length?(met?'Listener requirement met. ':'Listener requirement not met. '):'')+
            open+' of '+steps.length+' hops with open listener CVEs. '+
            count+' of '+steps.length+' with network exposure'+(required?' ('+required+' required)':' (optional)')+'. '+
            (count?'Verify patch status at hop '+networkHops.join(', ')+'. ':'')+
            'No evidence here confirms remote control.';
        return {met:met, required:required, count:count, networkHops:networkHops,
            open:open, gaps:gaps, details:details, summary:summary};
    }
    function serviceIndex(edges) {
        var flat=[];
        edges.forEach(function (e) {
            e.ports.forEach(function (r) {
                var text=[e.src,e.dst,r.rk_p,r.software,r.port_protocol,labels[r.port_class],+r.kev?'kev':''].join(' ').toLowerCase();
                flat.push({edge:e,row:r,text:text});
            });
        });
        return flat;
    }
    function matches(index, f) {
        var words=(f.query||'').toLowerCase().trim().split(/\s+/).filter(Boolean);
        var ports=new Set((f.port||'').trim().split(/[ ,]+/).filter(Boolean));
        var result=index.filter(function (item) {
            var e=item.edge,r=item.row;
            return (!f.type || e.type===f.type) && (!f.hop || e.hop===+f.hop) &&
                (!f.from || e.src.toLowerCase().includes(f.from.toLowerCase().trim())) &&
                (!f.to || e.dst.toLowerCase().includes(f.to.toLowerCase().trim())) &&
                (!ports.size || ports.has(r.rk_p)) &&
                (!f.protocol || (r.port_protocol||'').toLowerCase().split('/').includes(f.protocol)) &&
                (!f.grade || r.port_class===f.grade) &&
                (!f.risk || (f.risk==='kev'?+r.kev===1:f.risk==='open'?+r.exposure_count>0:!r.software)) &&
                (!f.min || +r.port_sessions>=+f.min) &&
                (!f.age || (+r.port_seen>0 && String(r.historic)===f.age)) &&
                words.every(function (s) {return item.text.includes(s);});
        });
        if (f.sort==='host') result.sort(function (a,b) {return a.edge.dst.localeCompare(b.edge.dst);});
        if (['port_seen','exposure_count','port_sessions'].includes(f.sort))
            result.sort(function (a,b) {return (+b.row[f.sort]||0)-(+a.row[f.sort]||0);});
        return result;
    }
    // Preserve incoming context for matched links without having to rescan
    // the whole graph for each match. Each pass moves one column to the left.
    function matchingGraph(edges,items) {
        var keep=new Set(items.map(function (m) {return m.edge.id;}));
        var prior=new Set(items.map(function (m) {return m.edge.from;}));
        edges.slice().sort(function (a,b) {return b.hop-a.hop;}).forEach(function (e) {
            if (prior.has(e.to)) {keep.add(e.id); prior.add(e.from);}
        });
        return edges.filter(function (e) {return keep.has(e.id);});
    }
    function asGraph(edges) {
        return {edges:edges,hosts:new Set(edges.map(function (e) {return e.dst;})).size,
            entries:new Set(edges.filter(function (e) {return e.type==='entry';}).map(function (e) {return e.src;})).size,
            internal:edges.filter(function (e) {return e.type==='host';}).length};
    }

    function subnetChecks(mvc) {
        var root=document.getElementById('rk-segments'), manager=mvc.Components.get('rk_segment_check');
        if (!root || !manager) return;
        root.replaceChildren();
        var top=el(root,'div','rs-top');
        el(top,'h3','','Subnet check');
        var saved=el(top,'select');
        saved.setAttribute('aria-label','Saved subnet checks');
        var user=window.Splunk && window.Splunk.util && window.Splunk.util.getConfigValue('USERNAME');
        var key='riskability.subnets.v1.'+location.pathname+'.'+user;
        var form=el(root,'form','rs-controls'), fields={}, last='';
        function field(id,title,placeholder,options) {
            var label=el(form,'label');
            el(label,'span','',title);
            var input=el(label,options?'select':'input'); fields[id]=input;
            if (options) options.forEach(function (o) {el(input,'option','',o[1]).value=o[0];});
            else {input.placeholder=placeholder; input.required=true; input.maxLength=55; input.spellcheck=false;}
            input.name=id;
            return input;
        }
        var a=field('origin','From subnet or IP','192.0.2.0/24');
        var b=field('target','To subnet or IP','198.51.100.0/24');
        var hops=field('hops','Max. hops','',Array.from({length:16},function (_,i) {return [i+1,i+1];}));
        hops.value='10';
        var rule=field('minimum','Open CVE on listener','',cveChoices(16));
        var days=field('days','Traffic window','',[[1,'24 hours'],[3,'3 days'],[7,'7 days'],[14,'14 days'],[30,'30 days'],[60,'60 days'],[90,'90 days']]);
        days.value='30';
        var run=el(form,'button','rs-run','Check subnets');run.type='submit';
        var reverse=button(top,'','Swap subnets',function () {var tmp=a.value; a.value=b.value; b.value=tmp; changed();},null,'Swap');
        var save=button(top,'','Save subnet check in this browser',function () {
            if (run.disabled || !form.reportValidity()) return;
            var v=values();
            try {
                var list=read().filter(function (x) {return JSON.stringify(x)!==JSON.stringify(v);});
                if (list.length>=30) throw Error('Remove a saved check first. This browser can store 30.');
                localStorage.setItem(key,JSON.stringify([v].concat(list)));
                library();saved.value='0';remove.disabled=false; feedback.textContent='Saved in this browser.';
            } catch (e) {feedback.textContent=e.message;}
        },null,'Save');
        var remove=button(top,'','Remove saved check',function () {
            try {
                var list=read();list.splice(+saved.value,1);
                localStorage.setItem(key,JSON.stringify(list));library();feedback.textContent='Removed from this browser.';
            } catch (e) {feedback.textContent=e.message;}
        },null,'Remove');
        var feedback=el(top,'span');feedback.setAttribute('role','status');
        var area=el(root,'div','rs-result');area.setAttribute('role','status');
        var timeout, data=manager.data('results',{count:1,output_mode:'json_rows'});
        function values() {
            var v={};Object.keys(fields).forEach(function (k) {v[k]=fields[k].value.trim();});return v;
        }
        function read() {
            var list=JSON.parse(localStorage.getItem(key)||'[]');
            return Array.isArray(list)?list:[];
        }
        function library() {
            saved.replaceChildren();el(saved,'option','','Saved checks').value='';remove.disabled=true;
            if (!user) {save.disabled=true;return;}
            try {
                read().forEach(function (v,i) {
                    el(saved,'option','',v.origin+' → '+v.target+' · '+v.days+'d · ≤ '+v.hops+' hops · CVE '+
                        (v.minimum==='0'?'any':v.minimum==='-1'?'every':'≥ '+v.minimum)).value=i;
                });
            } catch (e) {feedback.textContent='Browser storage unavailable.';}
        }
        function changed() {
            last='';area.replaceChildren();saved.value='';remove.disabled=true;feedback.textContent='';
            Array.from(rule.options).forEach(function (o) {o.disabled=+o.value>+hops.value;});
            if (+rule.value>+hops.value) rule.value=hops.value;
        }
        saved.onchange=function () {
            if (!saved.value) {remove.disabled=true;return;}
            var i=saved.value,v=read()[+i];
            Object.keys(fields).forEach(function (k) {fields[k].value=v[k];});changed();syncWindow();saved.value=i;remove.disabled=false;
        };
        function syncWindow() {
            var limit=Number(mvc.Components.get('default').get('rk_window_days'));
            if (![1,3,7,14,30,60,90].includes(limit)) return;
            Array.from(days.options).forEach(function (o) {o.disabled=+o.value>limit;});
            if (+days.value>limit) {
                days.value=String(limit);
                changed();
                feedback.textContent='Traffic window adjusted to the configured '+limit+' days.';
            }
        }
        mvc.Components.get('default').on('change:rk_window_days',syncWindow);
        form.oninput=changed; changed();library();syncWindow();
        function busy(on) {
            clearTimeout(timeout);
            if (on) timeout=setTimeout(function () {
                last='';problem('Splunk has not returned a result in two minutes. Check search capacity and try again.');
            },120000);
            run.disabled=on;reverse.disabled=on;saved.disabled=on;save.disabled=on || !user;remove.disabled=on || saved.value==='';
            Object.keys(fields).forEach(function (k) {fields[k].disabled=on;});
            run.textContent=on?'Checking…':'Check subnets';
        }
        function problem(text) {busy(false);area.replaceChildren();el(area,'div','rs-warning',text);}
        form.onsubmit=function (e) {
            e.preventDefault();
            var v=values();
            if (![v.origin,v.target].every(function (x) {return /^[0-9a-fA-F.:]+(?:\/\d{1,3})?$/.test(x);}))
                return problem('Enter two IPv4 or IPv6 addresses or CIDR networks.');
            last=String(Date.now());v.request=last;
            busy(true); area.textContent='Checking permitted observations across the full snapshot…';
            ['default','submitted'].forEach(function (name) {mvc.Components.get(name).set('seg_request',JSON.stringify(v));});
        };
        manager.on('search:error search:fail',function () {
            if (last) problem('Check unavailable. Verify the hourly snapshot and the riskability_route_analyst role.');
        });
        manager.on('search:done',function (job) {
            if (last && job.content && +job.content.resultCount===0) problem('No check result. Verify snapshot access and collection status.');
        });
        data.on('data',function () {
            if (!data.hasData()) return;
            var d=data.data(), r={};
            if (!d.rows.length) return;
            d.fields.forEach(function (f,i) {r[f.name||f]=d.rows[0][i];});
            if (!last || r.request!==last) return;
            if (r.problem) return problem(r.problem);
            if (!r.histogram) return problem('The snapshot returned an incomplete response.');
            busy(false);area.replaceChildren();
            var counts=JSON.parse(r.histogram), distances=Object.keys(counts);
            if (r.partial) el(area,'div','rs-warning','Partial result. The '+r.partial+' was reached. Counts are lower bounds. Narrow the subnets, time window or hop limit.');
            if (+r.latest && Date.now()/1000-Number(r.latest)>86400*Number(r.stale_days || 3))
                el(area,'div','rs-warning','Firewall observations are overdue. Check the source before interpreting this result.');
            var strip=el(area,'div','rs-strip');
            el(strip,'strong','',+r.matched?number(r.matched)+' of '+number(r.destinations)+' observed destination IPs match':
                r.partial?'No match in the evaluated subset':!+r.edges?'No traffic in this window':!+r.sources || !+r.destinations?'One or both networks lack observations':'No qualifying connection observed');
            el(strip,'span','',number(r.sources)+' observed source IPs · '+number(r.destinations)+' observed destination IPs');
            if (distances.length) {
                var row=el(area,'div','rs-bars');
                el(row,'span','','Destination IPs by shortest qualifying distance');
                var peak=Math.max.apply(null,Object.values(counts));
                distances.forEach(function (n) {
                    var item=el(row,'span','rs-distance');
                    el(item,'span','',n+(n==='1'?' hop':' hops'));
                    var bar=el(item,'i');bar.style.width=Math.max(2,Math.round(96*counts[n]/peak))+'px';
                    el(item,'strong','',number(counts[n]));
                });
            }
            el(area,'div','rs-caption','Traffic through '+new Date(+r.through*1000).toLocaleString()+
                (+r.latest?' · Last traffic '+new Date(+r.latest*1000).toLocaleString():'')+' · Across the feed, '+number(r.edges)+' connection records in this window, '+number(r.marked)+' with a listener CVE, '+
                number(r.missing)+' with gaps in service attribution. '+number(r.skipped)+' invalid or out-of-scope observations excluded.');
            el(area,'div','rs-caption','Separate permissions can occur at different times. An IP may be shared or reassigned. Missing evidence cannot confirm isolation.');
        });
    }
    function start(mvc) {
        subnetChecks(mvc);
        var root=document.getElementById('rk-routes'), manager=mvc.Components.get('rk_route_map');
        if (!root || !manager) return;
        var defaults=mvc.Components.get('default'), submitted=mvc.Components.get('submitted');
        var results=manager.data('results',{count:5000,output_mode:'json_rows'});
        var graph, rows, selected, service, focused=false, viewport, lastWidth=0, notice, expanded=false;
        var largeLimit=220, mounted=false;
        var snapshot, index, mode='map', filters={}, dialog=null, reviewed=[], reviewLabel='', editorName='';
        var routeMinimum=0, routeReport=null, serial=0;
        var summary=document.getElementById('rk-route-summary');
        function tokens(fn) { [defaults,submitted].forEach(fn); }
        // These requests are independent of the entry graph and its display caps.
        var directory=document.querySelector('#rk-host-check .rh-search'), remote=false;
        if (directory) setupDirectory();
        function setupDirectory() {
            var form=el(directory,'form'),criteria,page=1,steps,active=false;
            var search=mvc.Components.get('rk_host_page'), check=mvc.Components.get('rk_host_order');
            var pageData=search.data('results',{count:25,output_mode:'json_rows'});
            var checkData=check.data('results',{count:5001,output_mode:'json_rows'});
            function field(label,placeholder) {
                var parent=el(form,'label');el(parent,'span','',label);
                var input=el(parent,'input');input.placeholder=placeholder; input.maxLength=255;return input;
            }
            var from=field('From','Source contains'),to=field('To','Destination contains'),port=field('Port','Any');
            var submit=el(form,'button','','Search connections'); submit.type='submit';
            var ordered=el(directory,'div','rh-list'),seq=el(ordered,'input');
            seq.setAttribute('aria-label','Ordered list of hosts');seq.maxLength=3500;
            seq.placeholder='Host list in order, e.g. web-01 → app-03 → db-02';
            button(ordered,'','Check host list',function () {
                try {loadOrder(parseOrder(seq.value));} catch (e) {status.textContent=e.message;}
            },null,'Check host list');
            var status=el(directory,'div','rh-status');status.setAttribute('role','status');
            var resultsBox=el(directory,'div','rh-results');
            function lock(on) {
                active=on;
                directory.querySelectorAll('button,input').forEach(function (b) {b.disabled=on;});
            }
            function dispatch(name,value) {
                status.textContent='Checking the host inventory…';lock(true);
                tokens(function (t) {t.unset(name);t.set(name,JSON.stringify(value));});
            }
            function pageRequest(n) {
                page=n;criteria.page=n;resultsBox.replaceChildren();dispatch('host_criteria',criteria);
            }
            function loadOrder(list) {
                if (active) return;
                var pairs=Object.create(null); steps=list;
                list.forEach(function (s,i) {pairs[s.src]={dst:s.dst,hop:i+1};});
                dispatch('host_order',pairs);
            }
            form.onsubmit=function (e) {
                e.preventDefault();criteria={from:from.value.trim(),to:to.value.trim(),port:port.value.trim()};
                if (criteria.port && (!/^\d+$/.test(criteria.port)|| +criteria.port<1 || +criteria.port>65535)) {
                    status.textContent='Enter a port from 1 to 65535.';return;
                }
                pageRequest(1);
            };
            function read(data) {
                var d=data.data();
                return d.rows.map(function (row) {
                    var r={};d.fields.forEach(function (f,i) {r[f.name||f]=row[i];});return r;
                });
            }
            [search,check].forEach(function (m) {
                m.on('search:fail search:error',function () {lock(false);status.textContent='Inventory search failed. Check permissions and the hourly walk.';});
                m.on('search:done',function (job) {
                    if (job.content && +job.content.resultCount===0) {
                        lock(false);status.textContent='No matching connections observed. This does not establish isolation.';
                    }
                });
            });
            pageData.on('data',function () {
                if (!pageData.hasData()) return;
                var list=read(pageData);if (!list.length) return;
                lock(false);
                var total=+list[0].total;
                status.textContent=number(total)+' matching connections · Page '+page+' of '+number(Math.ceil(total/25));
                resultsBox.replaceChildren();
                if (total>25) {
                    button(resultsBox,'','Previous page',function () {pageRequest(page-1);},null,'Previous').disabled=page===1;
                    button(resultsBox,'','Next page',function () {pageRequest(page+1);},null,'Next').disabled=page*25>=total;
                }
                var table=el(resultsBox,'table'),head=el(el(table,'thead'),'tr'),body=el(table,'tbody');
                ['From','To','Ports','Sessions','Last seen',''].forEach(function (v) {el(head,'th','',v).scope='col';});
                list.forEach(function (r) {
                    var tr=el(body,'tr');
                    [r.src,r.dst,r.services,number(r.sessions),r.seen].forEach(function (v) {el(tr,'td','',v);});
                    button(el(tr,'td'),'','Inspect '+r.src+' to '+r.dst,function () {
                        seq.value=r.src+' → '+r.dst;loadOrder([{src:r.src,dst:r.dst}]);
                    },null,'Inspect');
                });
            });
            checkData.on('data',function () {
                if (!steps || !checkData.hasData()) return;
                var list=read(checkData);lock(false);
                if (list.length>5000) {status.textContent='Over 5,000 service rows. Check a shorter list. No partial route was loaded.';return;}
                var candidate=model(list);
                try {
                    var links=customRoute(candidate.edges,steps);
                    remote=true;rows=list;snapshot=candidate;index=serviceIndex(snapshot.edges);mounted=true;
                    useView('route',links);status.textContent=steps.length+' observed connections loaded.';
                    root.scrollIntoView({block:'start'});
                } catch (e) {
                    var missing=steps.filter(function (s) {return !candidate.edges.some(function (c) {return c.src===s.src && c.dst===s.dst;});});
                    status.textContent=missing.length?'No observation for '+missing.map(function (s) {return s.src+' → '+s.dst;}).join(', ')+'. The previous view is unchanged.':e.message;
                }
            });
        }
        function clearReview() {
            reviewed=[];
            tokens(function (t) {t.unset('route_scope');t.unset('review_context');t.unset('review_title');t.unset('review_total');});
            if (summary) summary.replaceChildren();
        }
        function message(s) {
            if (dialog) dialog.close();
            mounted=false;
            root.replaceChildren();
            el(root,'div','rr-message',s).setAttribute('role','status');
            if (s.indexOf('No ')===0) {
                mode='map'; selected=service=null;
                button(root,'rr-btn','Check a route independently of the map',function () {openPicker(true);},null,'Build route');
            }
        }
        function currentRoute() {
            if (mode==='route') return graph.edges;
            var lit=context(graph.edges,selected);
            return graph.edges.filter(function (e) {return lit.has(e.id);});
        }
        function reviewPage(page) {
            tokens(function (t) {t.unset('review_total');t.set('review_page',String(page));});
            showReview();
        }
        function showReview() {
            if (!summary || !reviewed.length) return;
            summary.replaceChildren();
            var page=+defaults.get('review_page') || 1, total=defaults.get('review_total');
            var bar=el(summary,'div','rr-summary-tools');
            el(bar,'strong','',total==null?'Loading findings…':number(total)+' unique findings');
            var all=defaults.get('review_context')==='all';
            var toggle=button(bar,'','Include excluded service findings for context',function () {
                tokens(function (t) {t.unset('review_total');t.set({review_context:all?'exposure':'all',review_page:'1'});});
                showReview();
            },null,all?'Hide excluded findings':'Include excluded findings');
            toggle.setAttribute('aria-pressed',String(all));
            if (+total>5000) {
                button(bar,'','Previous 5,000 findings',function () {reviewPage(page-1);},'prev').disabled=page===1;
                el(bar,'span','','Page '+page+' of '+Math.ceil(+total/5000));
                button(bar,'','Next 5,000 findings',function () {reviewPage(page+1);},'next').disabled=page*5000>=+total;
            }
            button(bar,'','Return to the network map',function () {root.scrollIntoView({block:'start'});root.querySelector('.rr-review').focus({preventScroll:true});},null,'Back to map');
            el(summary,'small','',all?'All matching listener findings. Excluded rows never count toward the requirement.':
                'Network exposure only. The CVE count does not confirm remote access. Include excluded findings to audit other matches.');
            var list=el(summary,'div','rr-reviewed');
            reviewed.forEach(function (e) {
                var item=el(list,'span');
                el(item,'b','','Hop '+e.hop);
                el(item,'span','',e.src+' → '+e.dst);
                el(item,'small','','Ports '+e.ports.map(function (p) {return p.rk_p;}).join(', '));
            });
        }
        defaults.on('change:review_total',showReview);
        function review(only) {
            if (expanded) expand();
            var nextReview=only?[Object.assign({},selected,{ports:[service]})]:currentRoute();
            var scope=scopeOf(nextReview), count=Object.keys(scope).length;
            var json=JSON.stringify(scope);
            if (json.length>45000) {
                routeNotice('This selection exceeds the review size limit. Narrow the map or select a specific route.');
                return;
            }
            reviewed=nextReview;
            reviewLabel=only?'Service findings · '+selected.dst+' · port '+service.rk_p:
                'Route findings · '+reviewed.length+' connection'+(reviewed.length===1?'':'s')+' · '+count+' destination'+(count===1?'':'s');
            tokens(function (t) {
                if (t.get('route_scope')!==json || t.get('review_page')!=='1') t.unset('review_total');
                // Push common checks into the indexed hostname predicate.
                // Larger branched scopes still use the full JSON membership test.
                var request={route_scope:json,review_title:reviewLabel,review_page:'1',review_context:'exposure'};
                var names=Object.keys(scope);
                for (var i=0;i<12;i++) request['review_host_'+i]=names.length>12?'*':names[i]||names[0];
                t.set(request);
            });
            showReview();
            var panel=document.getElementById('rk_route_review');
            if (panel) {
                panel.setAttribute('tabindex','-1');
                panel.focus({preventScroll:true});
                panel.scrollIntoView({block:'start'});
            }
        }
        function choose(e, p, source) {
            selected=e; service=p || e.ports[0];
            clearReview();
            draw(source);
        }
        function useView(kind, edges, item, settings, name) {
            routeMinimum=kind==='route' && settings ? Number(settings.minimum || 0):0;
            routeReport=kind==='route'?assess(routeSteps(edges),edges,routeMinimum):null;
            graph=asGraph(edges);
            mode=kind; focused=false; filters=settings || {};editorName=name || '';
            var edge=item && edges.find(function (e) {return e.id===item.edge.id;});
            edge=edge || edges[edges.length-1];
            var port=item && edge.ports.find(function (r) {return r.rk_p===item.row.rk_p;});
            choose(edge,port,'browse');
        }
        function resetMap() {
            if (remote) {
                remote=false;clearReview();
                if (results.hasData()) mount(); else message('No matching entry map. Search all host connections above.');
                return;
            }
            useView('map',snapshot.edges,{edge:selected,row:service});
        }
        function routeNotice(text) {
            notice.textContent=text;
            root.scrollIntoView({block:'start'});
        }
        defaults.on('change:pick_route',function (_,value) {
            if (!mounted || !value) return;
            tokens(function (t) {t.unset('pick_route');});
            var parts=value.split(' → ');
            try {
                if (parts.length<2) throw Error('This route has no connections.');
                var steps=parts.slice(1).map(function (dst,i) {return {src:parts[i],dst:dst};});
                useView('route',customRoute(snapshot.edges,steps));
                root.scrollIntoView({block:'start'});
            } catch (e) {routeNotice(e.message);}
        });
        defaults.on('change:pick_port',function (_,port) {
            if (!mounted || !port) return;
            var src=defaults.get('pick_src'),dst=defaults.get('pick_dst');
            tokens(function (t) {t.unset('pick_port');});
            var item=index.find(function (i) {return i.edge.src===src && i.edge.dst===dst && i.row.rk_p===String(port);});
            if (item) {useView('map',snapshot.edges,item);review(false);}
        });
        // Edits are staged in a native modal. Closing it leaves the map,
        // selected service and any running review untouched.
        function openPicker(build) {
            if (dialog) return;
            var box=dialog=el(document.body,'dialog','rr-picker');
            box.setAttribute('aria-label',build?'Build route':'Find connections');
            box.addEventListener('close',function () {box.remove(); if (dialog===box) dialog=null;});
            var top=el(box,'div','rrx-head');
            el(top,'h2','',build?'Build route':'Find connections');
            var user=window.Splunk && window.Splunk.util && window.Splunk.util.getConfigValue('USERNAME');
            var storeKey='riskability.routes.v1.'+location.pathname+'.'+user;
            var draft=build && mode==='route' ? routeSteps(graph.edges) : [];
            // A single starting node is deliberately not a checkable or savable link.
            var startNode='', byHost=build, labelsById={};
            var before=false, page=0, size=10, fields={}, timer, pool=index, hits=[], anchor, saved=[];
            var minimum, pending=false, report=null, rowNotes=[], receipt='', requestedToken='', listeners=[];
            // Ignore late pages, including those from a previous dialog.
            function subscribe(id,token,count,onRows) {
                var m=mvc.Components.get(id), data=m.data('results',{count:count,output_mode:'json_rows'});
                function received() {
                    if (!box.open || !data.hasData()) return;
                    var d=data.data();
                    if (!d || !d.rows || !d.rows.length) return;
                    var list=d.rows.map(function (r) {
                        var item={};
                        d.fields.forEach(function (f,i) {item[f.name||f]=r[i];});
                        return item;
                    });
                    if (!receipt || list[0].receipt!==receipt || token!==requestedToken) return;
                    receipt='';
                    try {onRows(list);} catch (err) {failed(err.message);}
                }
                function failed(msg) {
                    if (!box.open || token!==requestedToken) return;
                    receipt='';pending=false; apply.disabled=!draft.length;
                    alert.textContent=typeof msg==='string'?msg:token==='build_destination'?
                        'Subnet check failed. Check the route analyst role and the hourly snapshot.':'Inventory check failed. Retry or check the hourly snapshot.';
                }
                data.on('data',received);
                m.on('search:error search:fail',failed);
                listeners.push(function () {
                    data.off('data',received);m.off('search:error search:fail',failed);
                    tokens(function (t) {t.unset(token);});
                });
                return function (args) {
                    requestedToken=token;receipt='r'+(++serial);
                    args.receipt=receipt;
                    if (token==='build_destination') args.request=receipt;
                    tokens(function (t) {t.set(token,JSON.stringify(args));});
                };
            }
            box.addEventListener('close',function () {clearTimeout(timer);listeners.forEach(function (off) {off();});});
            var lib=el(top,'select');
            lib.setAttribute('aria-label',build?'Saved routes':'Saved filters');
            var load=button(top,'','Load selection',loadView,null,'Load');
            var remove=button(top,'','Delete selection',deleteView,null,'Delete');
            button(top,'','Close without applying',function () {box.close();},null,'Close');
            var text=el(box,'div','rrx-info');
            if (!build) text.textContent='Search by host, network, software or port. Using '+number(index.length)+' service rows from the dashboard.';
            if (build) {
                var picker=el(box,'div','rrx-stage rrx-picker-mode');
                var hostsButton=button(picker,'','Choose hosts and networks',function () {switchPicker(true);},null,'Hosts and networks');
                var servicesButton=button(picker,'','Choose connections by service',function () {switchPicker(false);},null,'Services');
                var guidance=el(picker,'small');
            }
            var alert=el(box,'div','rrx-alert');
            alert.setAttribute('role','status');
            var form=el(box,'div','rrx-form');
            function field(id,name,options,hint) {
                var label=el(form,'label','rrx-'+id);
                labelsById[id]=label;
                el(label,'span','',name);
                var input=el(label,options?'select':'input');
                fields[id]=input;
                if (options) options.forEach(function (op) {el(input,'option','',op[1]).value=op[0];});
                else {input.type='search';input.placeholder=hint||'';}
                if (id==='min') {input.type='number'; input.min='0';}
                if (!build && filters[id]) input.value=filters[id];
                input.oninput=function () {
                    page=0; clearTimeout(timer);
                    if (build && !pending) {receipt='';anchor=null;body.replaceChildren();}
                    timer=setTimeout(render,options?0:build?400:100);
                };
                return input;
            }
            field('query','Search',null,build?'Host, port or software':'Any words, e.g. app-03 tomcat');
            field('from','From',null,'Source contains');
            field('to','To',null,'Destination contains');
            field('port',build?'Filter by port':'Port',null,build?'Any port':'443, 8080');
            if (!build) {
                field('protocol','Protocol',[['','Any'],['tcp','TCP'],['udp','UDP']]);
                field('type','Connection',[['','Any'],['entry','Entry network'],['host','Host to host']]);
                field('grade','Evidence',[['','Any']].concat(Object.keys(labels).filter(function (k) {return k!=='permitted';}).map(function (k) {return [k,labels[k]];})));
                field('risk','Listener',[['','Any'],['open','Open findings'],['kev','Known exploited'],['missing','Unknown listener']]);
                field('age','Observation',[['','Any'],['0','Recent'],['1','Historical']]);
                field('min','Min. sessions',null,'0');
                field('hop','Map hop',[['','Any']].concat(Array.from(new Set(snapshot.edges.map(function (e) {return e.hop;}))).sort().map(function (h) {return [String(h),h];})));
                field('sort','Order by',[['','Map order'],['host','Destination'],['port_seen','Last seen'],['port_sessions','Most sessions'],['exposure_count','Most open CVEs']]);
            }
            if (build) {
                field('subnet','Subnet or IP',null,'Filter inventory by CIDR or IP').maxLength=55;
                minimum=field('minimum','Open CVE on listener',cveChoices(12));
                minimum.value=String(mode==='route'?routeMinimum:0);
                minimum.oninput=null;
                minimum.onchange=invalidate;
                var targetBar=el(box,'div','rrx-stage rrx-destination');
                button(targetBar,'','Use whole subnet',function () {
                    try {
                        var cidr=destinationCIDR(fields.subnet.value);
                        add({edge:{src:endpoint(),dst:cidr},row:{rk_p:''}});
                    } catch (e) {alert.textContent=e.message;fields.subnet.focus();}
                },null,'Use whole subnet');
                el(targetBar,'small','','Enter a CIDR in Subnet or IP to finish here. The last hop covers all ports.');
                var entry=el(box,'div','rrx-stage');
                var input=el(entry,'input');input.placeholder='Paste ordered hosts, separated by commas or arrows';
                input.maxLength=3500;input.setAttribute('aria-label','Paste host sequence');input.style.flex='1';
                button(entry,'','Check sequence on this map',function () {
                    try {
                        var steps=parseOrder(input.value);
                        draft=validateProposal(steps);startNode='';before=false;setFields({});stage();
                    } catch (e) {alert.textContent=e.message;}
                },null,'Use host list');
            }
            var chain=el(box,'div','rrx-chain'); chain.hidden=!build;
            var outcome=el(box,'div','rrx-outcome');outcome.hidden=true;
            outcome.setAttribute('role','status');
            var controls=el(box,'div','rrx-controls');
            var total=el(controls,'strong');total.setAttribute('aria-live','polite');
            button(controls,'','Clear search and filters',function () {setFields({}); render(); fields.query.focus();},null,'Clear filters');
            var prev=button(controls,'','Previous page',function () {page--;render();},'prev');
            var counter=el(controls,'span');
            var next=button(controls,'','Next page',function () {page++;render();},'next');
            var grid=el(box,'div','rrx-grid'),table=el(grid,'table');
            var heading=el(el(table,'thead'),'tr');
            function headings(names) {
                heading.replaceChildren();
                names.forEach(function (s) {el(heading,'th','',s).scope='col';});
            }
            if (!build) headings(['From','To','Service','Software','Evidence','Sessions','Open CVEs','Last seen','']);
            var body=el(table,'tbody');
            var footer=el(box,'div','rrx-foot');
            var name=el(footer,'input');
            name.placeholder=build?'Route name':'Filter name';
            name.maxLength=70; name.setAttribute('aria-label',name.placeholder);
            name.value=(build?mode==='route':mode==='filtered')?editorName:'';
            var save=button(footer,'','Save in this browser',saveView,null,'Save');
            el(footer,'span','','Saved in this browser');
            var apply=button(footer,'rrx-primary',build?'Check this route against the full snapshot':'Show matching connections and upstream context',applyView,null,build?'Check route':'Apply filters');
            function values() {
                var f={};
                Object.keys(fields).forEach(function (k) {if (fields[k].value) f[k]=fields[k].value;});
                return f;
            }
            function setFields(f) {
                Object.keys(fields).forEach(function (k) {if (k!=='minimum') fields[k].value=f[k]||'';});
                page=0;
            }
            function readLibrary() {
                if (!user) throw Error('A signed-in Splunk user is required for saved views.');
                var list=JSON.parse(localStorage.getItem(storeKey)||'[]');
                if (!Array.isArray(list)) throw Error('Saved views could not be read.');
                return list;
            }
            function updateLibrary(value) {
                lib.replaceChildren();
                el(lib,'option','',build?'Saved routes':'Saved filters').value='';
                try {
                    saved=readLibrary();
                    saved.forEach(function (s,i) {
                        if (s.build!==build) return;
                        var option=el(lib,'option','',s.name);option.value=String(i);
                        if (s.name===value) option.selected=true;
                    });
                } catch (e) {alert.textContent=e.message;}
                lib.onchange=function () {load.disabled=remove.disabled=lib.value==='';};
                lib.onchange();
            }
            function loadView() {
                var s=saved[lib.value];
                if (!s) return;
                try {
                    if (build) {
                        draft=validateProposal(s.steps);
                        startNode='';
                        minimum.value=String(s.minimum || 0);
                        if (!minimum.value) minimum.value='0';
                    }
                    setFields(build?{}:s.filters);name.value=s.name;before=false;
                    stage();alert.textContent=build?'Proposal loaded. Check route to refresh evidence.':'Loaded against the current snapshot.';
                } catch (e) {alert.textContent=e.message;}
            }
            function saveView() {
                var label=name.value.trim();
                if (!label) {alert.textContent='Enter a name to save.';name.focus();return;}
                try {
                    var all=readLibrary(), i=all.findIndex(function (s) {return s.name===label && s.build===build;});
                    if (i>=0 && !window.confirm('Replace “'+label+'” in this browser?')) return;
                    var obj=build?{name:label,build:true,steps:validateProposal(draft),minimum:+minimum.value}:{name:label,build:false,filters:values()};
                    if (i<0) all.push(obj); else all[i]=obj;
                    localStorage.setItem(storeKey,JSON.stringify(all));updateLibrary(label);alert.textContent='Saved “'+label+'”.';
                } catch (e) {alert.textContent='Could not save. '+e.message;}
            }
            function deleteView() {
                var s=saved[lib.value];
                if (!s || !window.confirm('Delete “'+s.name+'” from this browser?')) return;
                try {
                    var all=readLibrary().filter(function (v) {return v.name!==s.name || v.build!==build;});
                    localStorage.setItem(storeKey,JSON.stringify(all));updateLibrary();
                    alert.textContent='Removed “'+s.name+'”.';
                } catch (e) {alert.textContent=e.message;}
            }
            var requestPage, requestNodes, requestCheck, requestDestination;
            if (build) {
                requestNodes=subscribe('rk_build_nodes','build_nodes',10,showPage);
                requestPage=subscribe('rk_build_page','build_page',10,showPage);
                requestCheck=subscribe('rk_build_check','build_check',5001,checked);
                requestDestination=subscribe('rk_build_destination','build_destination',1,showDestination);
            }
            function invalidate() {
                if (pending) {receipt='';requestedToken='';}
                pending=false;report=null;
                outcome.hidden=true;outcome.replaceChildren();
                rowNotes.forEach(function (node) {node.textContent='';});
                alert.textContent='';
                apply.disabled=save.disabled=!draft.length;
            }
            function switchPicker(hosts) {
                if (hosts===byHost) return;
                byHost=hosts;
                setFields({});stage();fields.query.focus();
            }
            function endpoint() {
                return draft.length?(before?draft[0].src:draft[draft.length-1].dst):startNode;
            }
            function destination() {
                var last=draft[draft.length-1];
                return last && last.dst.includes('/')?last:null;
            }
            function browse() {
                if (pending || (destination() && !before)) return;
                var fixed=endpoint(), dir=fixed?(before?'before':'after'):'first';
                var used=Object.create(null);
                if (startNode) used[startNode]=1;
                draft.forEach(function (s) {used[s.src]=used[s.dst]=1;});
                var q=values();
                anchor=null;prev.disabled=next.disabled=true;
                body.replaceChildren();counter.textContent='';
                total.textContent='Reading inventory…';
                receipt='';
                if (draft.length>=12) {total.textContent='Route limit reached. Remove a hop to add another.';return;}
                if (byHost) {
                    var subnet=inventorySubnet(q.subnet || '');
                    if (subnet===null) {total.textContent='Enter a valid IPv4 or IPv6 address or CIDR.';return;}
                    requestNodes({entries:dir==='after'?0:1,used:used,page:page,term:(q.query||'').trim(),subnet:subnet});
                    return;
                }
                if (q.port && !fields.port.disabled && (!/^\d{1,5}$/.test(q.port)||+q.port<1||+q.port>65535)) {
                    total.textContent='Enter one port from 1 to 65535.';return;
                }
                requestPage({direction:dir,anchor:fixed,used:used,page:page,term:(q.query||'').trim(),
                    port:fields.port.disabled?'':q.port?String(+q.port):'',from:fields.from.disabled?'':(q.from||'').trim(),
                    to:fields.to.disabled?'':(q.to||'').trim()});
            }
            function showPage(list) {
                var count=Number(list[0].total);
                var pages=Math.max(1,Math.ceil(count/size));
                total.textContent=number(count)+(byHost?' inventory matches':endpoint()?' choices · traffic checked on apply':' observed services');
                counter.textContent=(page+1)+' / '+pages;
                prev.disabled=!page;next.disabled=page>=pages-1;
                body.replaceChildren();anchor=null;
                if (!count) el(el(body,'tr'),'td','rrx-empty','No matching inventory. You can also paste a host list.').colSpan=byHost?4:5;
                else list.forEach(function (r) {
                    if (byHost) {
                        var line=el(body,'tr'), first=!endpoint();
                        var address=r.sample?(r.sample+(+r.addresses>1?' +'+(+r.addresses-1):'')):'—';
                        [r.node,r.category,r.label||address].forEach(function (v) {el(line,'td','',v);});
                        var pick=button(el(line,'td'),'',(first?'Start at ':'Add host ')+r.node,function () {
                            if (first) {startNode=r.node;setFields({});stage();}
                            else {
                                var edge=before?{src:r.node,dst:endpoint()}:{src:endpoint(),dst:r.node};
                                add({edge:edge,row:{rk_p:''}});
                            }
                            fields.query.focus();
                        },null,first?'Start here':before?'Add before':'Add next');
                        if (!anchor) anchor=pick;
                        return;
                    }
                    var tr=el(body,'tr'), port=r.port==='*'?'':String(r.port);
                    [r.src,r.dst,port || 'Any port',r.software || '—'].forEach(function (v) {el(tr,'td','',v);});
                    var act=button(el(tr,'td'),'','Add '+r.src+' to '+r.dst+' '+port,function () {
                        add({edge:r,row:{rk_p:port}});
                    },null,'Add');
                    act.disabled=draft.length>=12;
                    if (!anchor) anchor=act;
                });
                grid.scrollTop=0;
            }
            function checkDestination() {
                var target=destination();
                pending=apply.disabled=true;
                alert.textContent='Checking permitted traffic into '+target.dst+'…';
                requestDestination({kind:'destination',origin:target.src,target:target.dst});
            }
            function showDestination(list) {
                pending=false;apply.disabled=false;
                var data=list[0], target=destination();
                if (!target || data.problem) throw Error(data.problem || 'The destination changed. Check again.');
                var n=Number(data.observed), exposed=Number(data.exposed), unknown=Number(data.unattributed);
                if (![n,exposed,unknown].every(function (v) {return Number.isSafeInteger(v) && v>=0;}) ||
                    exposed+unknown>n || !(+data.captured>0) || !(+data.through>0))
                    throw Error('Incomplete subnet result. Check the traffic snapshot.');
                if (report.stamps.some(function (stamp) {return !(stamp>0) || Math.abs(stamp-data.captured)>7200;}))
                    throw Error('The host and subnet snapshots are out of sync. Refresh the hourly data before comparing them.');
                var total=draft.length, gaps=report.gaps.slice();
                if (!n) gaps.push(total);
                var required=+minimum.value===-1?total:+minimum.value;
                var count=report.count+Number(exposed>0);
                alert.textContent='';
                rowNotes[total-1].textContent=n?number(n)+' destination IPs with traffic':'No matching traffic observed';
                var message=gaps.length?'Missing traffic at hop '+gaps.join(', '):
                    count<required?'Listener requirement not met':'Traffic observed at every hop';
                el(outcome,'strong',gaps.length || count<required?'rrx-warn':'',message);
                el(outcome,'span','',count+' of '+total+' hops with network exposure'+(required?' · '+required+' required':' · optional'));
                var strip=el(outcome,'div','rrx-totals');
                [[n,'Destination IPs with traffic'],[exposed,'With network exposure'],[unknown,'Without a matched listener']].forEach(function (item) {
                    var cell=el(strip,'div');
                    el(cell,'b','',number(item[0]));el(cell,'span','',item[1]);
                });
                el(outcome,'div','',target.src+' → '+target.dst+' · Any port · '+data.window_start+' – '+data.window_end);
                if (n) el(outcome,'div',+data.stale?'rrx-warn':'','Last observed '+data.last_seen+(+data.stale?' · Historical traffic':''));
                if (+data.skipped) el(outcome,'div','rrx-warn',number(data.skipped)+' observations excluded across the snapshot.');
                el(outcome,'small','','Each destination IP counts once. Separate observations do not prove a continuous session or remote control. Missing traffic cannot establish isolation.');
                outcome.hidden=false;
                outcome.scrollIntoView({block:'nearest'});
            }
            function checked(list) {
                pending=false;apply.disabled=false;
                if (list.length>5000) throw Error('More than 5,000 service rows. Shorten this check. No partial result was applied.');
                var candidate=model(list);
                if (destination()) {
                    report=assess(draft.slice(0,-1),candidate.edges,0);
                    report.stamps=list.filter(function (r) {return r.src && r.dst;}).map(function (r) {return +r.collected_at;});
                    report.details.forEach(function (detail,i) {rowNotes[i].textContent=detail;});
                    checkDestination();
                    return;
                }
                report=assess(draft,candidate.edges,+minimum.value);
                if (report.gaps.length) {
                    alert.textContent=report.summary;
                    rowNotes.forEach(function (node,i) {node.textContent=report.details[i];});
                    return;
                }
                var links=customRoute(candidate.edges,draft);
                remote=true;rows=list;snapshot=candidate;index=serviceIndex(snapshot.edges);mounted=true;
                box.close();
                useView('route',links,null,{minimum:+minimum.value},name.value.trim());
                root.scrollIntoView({block:'start'});
            }
            function applyView() {
                try {
                    if (build) {
                        if (pending || !draft.length) return;
                        clearTimeout(timer);
                        draft=validateProposal(draft);
                        if (+minimum.value>draft.length) throw Error('The required hop count exceeds the route length.');
                        var pairs=Object.create(null);
                        draft.forEach(function (s,i) {if (!s.dst.includes('/')) pairs[s.src]={dst:s.dst,hop:i+1};});
                        invalidate();
                        if (destination() && draft.length===1) {
                            report={gaps:[],count:0,stamps:[]};
                            checkDestination();return;
                        }
                        pending=apply.disabled=true;
                        alert.textContent='Checking each connection…';
                        requestCheck({pairs:pairs});
                        return;
                    }
                    render();
                    if (apply.disabled) return;
                    var list=matchingGraph(snapshot.edges,hits);
                    box.close();
                    useView('filtered',list,hits[0],values(),name.value.trim());
                } catch (e) {pending=false;apply.disabled=!draft.length;alert.textContent=e.message;}
            }
            function add(item) {
                var link={src:item.edge.src,dst:item.edge.dst,port:item.row.rk_p||''};
                var nextDraft=before?[link].concat(draft):draft.concat(link);
                try {validateProposal(nextDraft);} catch (e) {alert.textContent=e.message;return;}
                draft=nextDraft;startNode='';
                setFields({});alert.textContent='';stage();
            }
            function stage() {
                if (!build) {render();return;}
                invalidate();
                receipt='';requestedToken='';anchor=null;
                var finished=!!destination() && !before;
                targetBar.hidden=!byHost || before || !endpoint() || finished || draft.length>=12;
                picker.hidden=entry.hidden=controls.hidden=grid.hidden=finished;
                labelsById.query.hidden=finished;
                text.textContent=finished?'Check route to count distinct IPs with permitted traffic into the destination subnet. Remove the last hop to change the destination.':
                    'Start with an entry network or host, then add one host at a time. Leave No requirement selected to check traffic alone.';
                chain.replaceChildren();rowNotes=[];
                hostsButton.setAttribute('aria-pressed',String(byHost));
                servicesButton.setAttribute('aria-pressed',String(!byHost));
                guidance.textContent=byHost?'Use Subnet or IP to find a host. Each new hop starts with Any port.':
                    'Select a service to set its destination port. You can switch back without losing your route.';
                headings(byHost?['Host or network','Type','Address or name','']:['From','To','Proposed port','Software','']);
                ['from','to','port'].forEach(function (id) {labelsById[id].hidden=byHost || finished;});
                labelsById.subnet.hidden=!byHost || finished;
                fields.query.placeholder=byHost?'Host, address or network name':'Host, port or software';
                fields.from.disabled=!!endpoint() && !before;
                fields.to.disabled=fields.port.disabled=!!draft.length && before;
                var bar=el(chain,'div','rrx-stage');
                el(bar,'strong','',draft.length?'Route · '+draft.length+' of 12 connections':startNode?'Start · '+startNode:
                    byHost?'Choose the starting host or entry network':'Choose the first connection');
                if (!draft.length && !startNode) {
                    if (selected) button(bar,'','Start with inspected connection',function () {add({edge:selected,row:service});},null,'Use current connection');
                } else {
                    if (draft.length) ['Add before','Add after'].forEach(function (title,i) {
                        if (destination() && i) {
                            if (before) button(bar,'','Finish editing sources',function () {before=false;setFields({});stage();},null,'Done');
                            return;
                        }
                        var b=button(bar,'',title,function () {before=!i;setFields({});stage();},null,title);
                        b.disabled=!i && draft[0].src.includes('/');
                        b.setAttribute('aria-pressed',String(before===!i));
                    });
                    button(bar,'','Remove all steps',function () {draft=[];startNode='';before=false;setFields({});stage();},null,'Clear route');
                    var list=el(chain,'div','rrx-steps');
                    draft.forEach(function (edge,i) {
                        var row=el(list,'div');
                        el(row,'b','',i+1+'.');
                        var label=el(row,'span','',edge.src+' → '+edge.dst);
                        rowNotes.push(el(label,'small','rrx-verdict'));
                        var choice=el(row,'div','rrx-port-choice'), hop=' at hop '+(i+1);
                        choice.setAttribute('role','group');
                        choice.setAttribute('aria-label','Destination port'+hop);
                        if (edge.dst.includes('/')) {
                            el(choice,'strong','','Whole subnet · Any port');
                            button(row,'','Remove hop '+(i+1),function () {
                                draft.pop();before=false;byHost=true;
                                if (!draft.length) startNode=edge.src;
                                setFields({subnet:edge.dst});stage();fields.subnet.focus();
                            },null,'Remove');
                            return;
                        }
                        var any=button(choice,'','Any port'+hop,function () {scope(true);},null,'Any port');
                        var exact=button(choice,'','Specific port'+hop,function () {scope(false);ports.focus();},null,'Specific port');
                        var ports=el(choice,'input');
                        ports.type='number';ports.min='1';ports.max='65535';ports.required=true;
                        ports.setAttribute('aria-label','Port'+hop);
                        var previousPort=edge.port==='invalid'?'':edge.port;
                        function scope(all) {
                            any.setAttribute('aria-pressed',String(all));
                            exact.setAttribute('aria-pressed',String(!all));
                            ports.disabled=all;
                            ports.placeholder=all?'Any':'1–65535';
                            ports.value=all?'':previousPort;
                            draft[i].port=all?'':previousPort || 'invalid';
                            invalidate();
                        }
                        scope(edge.port==='');
                        ports.oninput=function () {
                            previousPort=ports.validity.badInput?'':ports.value;
                            draft[i].port=previousPort || 'invalid';
                            invalidate();
                        };
                        if (i===0 || i===draft.length-1)
                            button(row,'','Remove hop '+(i+1),function () {
                                if (draft.length===1 && byHost) startNode=edge.src;
                                draft.splice(i,1);if (!draft.length) before=false;
                                setFields({});stage();
                            },null,'Remove');
                    });
                    if (!before) list.scrollTop=list.scrollHeight;
                }
                if (!finished && endpoint() && draft.length<12) el(chain,'small','',before?'Choose a source before '+endpoint():'Choose the next '+(byHost?'host':'service')+' after '+endpoint());
                page=0;render();
            }
            function render() {
                clearTimeout(timer);
                if (!box.isConnected) return;
                if (build) {browse();return;}
                hits=matches(pool,values());
                var pages=Math.max(1,Math.ceil(hits.length/size));
                page=Math.max(0,Math.min(pages-1,page));
                prev.disabled=!page;next.disabled=page>=pages-1;
                apply.disabled=!hits.length;
                total.textContent=number(hits.length)+' matching services';
                counter.textContent=(page+1)+' / '+pages;
                body.replaceChildren();anchor=null;
                hits.slice(page*size,(page+1)*size).forEach(function (item) {
                    var e=item.edge,r=item.row,tr=el(body,'tr');
                    [e.src,e.dst,(r.port_protocol||'').toUpperCase()+' '+r.rk_p,r.software||'Unknown',
                        labels[r.port_class]||'Other traffic',number(r.port_sessions),number(r.exposure_count),r.seen].forEach(function (x) {el(tr,'td','',x);});
                    if (+r.kev) el(tr.children[4],'strong','rrx-kev',' KEV');
                    var act=button(el(tr,'td'),'','Inspect '+e.src+' → '+e.dst+' port '+r.rk_p,function () {
                        box.close();useView('map',snapshot.edges,item);
                    },null,'Inspect');
                    if (!anchor) anchor=act;
                });
                if (!hits.length) {
                    var msg='No matching services. Clear a filter or try a different search.';
                    el(el(body,'tr'),'td','rrx-empty',msg).colSpan=9;
                }
                grid.scrollTop=0;
            }
            fields.query.onkeydown=function (event) {
                if (event.key==='Enter'||event.key==='ArrowDown') {
                    event.preventDefault();
                    if (!build || !anchor) render();
                    if (anchor) {if (event.key==='Enter') anchor.click();else anchor.focus();}
                }
            };
            updateLibrary();box.showModal();stage();fields.query.focus();
        }
        function expand() {
            expanded=!expanded;
            root.classList.toggle('rr-big',expanded);
            if (expanded) {
                root.setAttribute('role','dialog');
                root.setAttribute('aria-modal','true');
            } else {
                root.setAttribute('role','region');
                root.removeAttribute('aria-modal');
            }
            draw('expand');
        }
        document.addEventListener('keydown',function (e) {
            if (dialog) return;
            if (e.key==='Escape' && expanded) { e.preventDefault(); expand(); }
            if (expanded && e.key==='Tab') {
                var all=root.querySelectorAll('button:not(:disabled),[tabindex="0"],select');
                var first=all[0],last=all[all.length-1];
                if (!root.contains(document.activeElement)) {e.preventDefault();first.focus();}
                else if (e.shiftKey && document.activeElement===first) {e.preventDefault();last.focus();}
                else if (!e.shiftKey && document.activeElement===last) {e.preventDefault();first.focus();}
            }
        });
        function draw(source) {
            if (!mounted) return;
            var restore=source==='resize' && root.contains(document.activeElement) &&
                (document.activeElement.dataset.control || 'expand');
            var old=viewport, sx=old ? old.scrollLeft : 0, sy=old ? old.scrollTop : 0;
            root.replaceChildren();
            var head=el(root,'div','rr-head');
            var tools=el(head,'div','rr-tools');
            button(tools,'rr-btn','Find connections',function () {openPicker(false);},null,'Find connections').dataset.control='browse';
            button(tools,'rr-btn',mode==='route'?'Edit route':'Build route',function () {openPicker(true);},null,mode==='route'?'Edit route':'Build route');
            if (mode!=='map' || remote) button(tools,'rr-btn','Clear view',resetMap,null,'Clear view');
            var counts=el(head,'div','rr-counts');
            [[graph.entries,'entry networks','entry network'],[graph.hosts,'hosts','host'],[graph.internal,'host-to-host links','host-to-host link']].forEach(function (c) {
                var stat=el(counts,'span');el(stat,'b','',number(c[0]));el(stat,'span','',c[0]===1?c[2]:c[1]);
            });
            tools=el(head,'div','rr-tools rr-right');
            var focus=button(tools,'rr-btn',focused?'Show map':'Focus on the selected link and its upstream evidence',function () {
                focused=!focused;draw('focus');
            },'focus',focused?'Show map':'Focus');
            focus.dataset.control='focus';
            focus.hidden=mode==='route';
            focus.setAttribute('aria-pressed',String(focused));
            button(tools,'rr-btn',expanded?'Exit presentation':'Presentation mode',expand,'expand',expanded?'Exit':'Present').dataset.control='expand';
            if (mode!=='map') {
                var details=el(root,'div','rr-state');
                el(details,'strong','',editorName || (mode==='route'?'Custom route':'Filtered view'));
                el(details,'span','',mode==='route'?[graph.edges[0].src].concat(graph.edges.map(function (e) {return e.dst;})).join(' → '):
                    Object.keys(filters).map(function (k) {return k+' = '+filters[k];}).join('  ·  ')+'  ·  Incoming context included');
            }
            if (mode==='route' && routeReport) {
                var evidence=el(root,'div','rr-evidence');
                evidence.setAttribute('role','status');
                evidence.setAttribute('aria-label',routeReport.summary);
                var hops=graph.edges.length;
                function metric(label,value,detail,highlight) {
                    var item=el(evidence,'div',highlight?'rr-attention':'');
                    el(item,'span','',label);
                    el(item,'strong','',value);
                    el(item,'small','',detail);
                }
                metric('Traffic observed',(hops-routeReport.gaps.length)+' of '+hops+' hops','Permitted firewall traffic');
                metric('Open listener CVEs',routeReport.open+' of '+hops+' hops','Includes local findings');
                metric('Network exposure',routeReport.count+' of '+hops+' hops',
                    routeReport.required?(routeReport.met?'Requirement met':'Requirement not met')+' · '+routeReport.required+' required':'No requirement',
                    routeReport.count || !routeReport.met);
                metric('Remote control','Not established',routeReport.count?
                    'Verify patch status at hop '+routeReport.networkHops.join(', '):'Traffic alone cannot confirm access');
            }
            notice=el(root,'div','rr-notice');
            var warnings=[];
            if (remote) el(root,'div','rr-state','Showing requested host connections only. Clear view to return to the entry map.');
            if (+defaults.get('walk_delay')===1) warnings.push('Check freshness. The hourly walk or firewall feed is overdue or unavailable.');
            if (+rows[0].map_count>rows.length) warnings.push('Partial data. Showing '+number(rows.length)+' of '+number(rows[0].map_count)+' port rows. Narrow the filters.');
            if (+rows[0].rk_mixed_walked_at===1) warnings.push('The map includes more than one hourly walk.');
            if (rows.some(function (r) { return !r.collected_at || (r.rk_walked_at && Math.abs(+r.rk_walked_at-Number(r.collected_at))>600) || (r.listener_at && Math.abs(+r.collected_at-Number(r.listener_at))>7200); }))
                warnings.push('Port or listener data is missing or out of sync. Check the scheduled searches.');
            var active=new Set(currentRoute().map(function (e) {return e.id;}));
            var visible=focused?graph.edges.filter(function (e) {return active.has(e.id);}):graph.edges;
            if (visible.length>largeLimit) {
                visible=visible.filter(function (e) {return active.has(e.id);})
                    .concat(visible.filter(function (e) {return !active.has(e.id);})).slice(0,largeLimit);
                if (!visible.includes(selected)) visible[largeLimit-1]=selected;
                warnings.push('Map limited to '+largeLimit+' links. Use Find connections to search the loaded services.');
            }
            notice.textContent=warnings.join(' ');
            var body=el(root,'div','rr-body');
            var stage=el(body,'div','rr-stage');
            viewport=el(stage,'div','rr-viewport');
            viewport.tabIndex=0;
            viewport.setAttribute('aria-label','Scrollable network map. Select a port label or host to inspect traffic.');
            var panel=el(body,'div','rr-detail');
            var g=layout(visible,viewport.clientWidth,active,selected,focused);
            lastWidth=root.clientWidth;
            var scene=el(viewport,'div','rr-scene');
            if (focused && mode!=='route') comparison(stage);
            scene.style.width=g.width+'px';scene.style.height=g.height+'px';
            var ink=svg(scene,'svg',{width:g.width,height:g.height,'aria-hidden':true,'class':'rr-ink'});
            g.columns.forEach(function (c,i) {
                var title=el(scene,'div','rr-column');
                title.style.left=c[0].x+'px';
                el(title,'span','',i?'Hop '+i:(mode==='route' && graph.edges[0].type==='host'?'Source':'Entry'));
                el(title,'small','',c.length);
            });
            visible.slice().sort(function (a,b) {return active.has(a.id)-active.has(b.id) || (a===selected)-(b===selected);}).forEach(function (e) {
                var a=g.nodes.get(e.from), b=g.nodes.get(e.to), x1=a.x+g.card/2, x2=b.x-g.card/2;
                var mid=(x1+x2)/2, y=g.badges.get(e.id) || (a.y+b.y)/2;
                var lit=active.has(e.id), current=e===selected;
                var anyPort=mode==='route' && !e.only;
                var grade=current && mode!=='route'?service.port_class:e.grade;
                var cls='rr-grade-'+grade+(lit?' is-lit':'')+(current?' is-current':'');
                var gp=svg(ink,'g',{'class':cls});
                var xgap=(x2-x1)*.23;
                var d='M'+x1+' '+a.y+' C'+(x1+xgap)+' '+a.y+' '+(mid-xgap)+' '+y+' '+mid+' '+y+
                    ' S'+(x2-xgap)+' '+b.y+' '+x2+' '+b.y;
                svg(gp,'path',{d:d,'class':'rr-link'});

                svg(gp,'path',{d:'M'+(x2-9)+' '+(b.y-5)+'l9 5 -9 5z','class':'rr-arr'});
                var hit=svg(gp,'path',{d:d,'class':'rr-hit'});
                var desc=e.src+' → '+e.dst+' · '+(anyPort?'Any port · observed ':'')+
                    e.ports.map(function (p) {return (p.port_protocol || 'Port')+' '+p.rk_p;}).join(', ')+
                    ' · '+number(e.sessions)+' sessions · '+labels[grade];
                svg(hit,'title',{}).textContent=desc;
                hit.addEventListener('click',function () {choose(e,null,'edge');});
                if (!g.badges.has(e.id)) return;
                var badge=button(scene,'rr-badge '+cls,desc,function () { choose(e,null,'edge'); });
                badge.style.left=mid+'px';badge.style.top=y+'px';
                badge.setAttribute('aria-pressed',String(current));
                if (current) badge.dataset.control='edge';
                el(badge,'span','',anyPort?'Any port':current?service.rk_p:e.primary);
                if (mode!=='route' && e.ports.length>1) el(badge,'small','','+'+(e.ports.length-1));
            });
            g.nodes.forEach(function (n) {
                var on=n.id===selected.to || n.id===selected.from;
                var host=button(scene,'rr-card'+(n.active?' is-lit':'')+(on?' is-current':'')+(n.col?'':' rr-entry'),
                    n.name+' · cycle through '+n.links.length+' connections',function () {
                        var idx=n.links.indexOf(selected);
                        choose(n.links[(idx+1)%n.links.length],null,'edge');
                    });
                host.style.left=n.x+'px';host.style.top=n.y+'px';host.style.width=g.card+'px';
                var symbol=el(host,'span','rr-symbol');icon(symbol,n.col || n.links[0].type==='host'?'host':'network');
                var meta=el(host,'span','rr-meta');
                el(meta,'strong','',n.name);
                var sw=new Set();
                n.incoming.forEach(function (e) { e.ports.forEach(function (p) {if (p.software) sw.add(p.software);}); });
                var sub=!n.col?n.links.length+(n.links.length===1?' connection':' connections'):
                    (n.id===selected.to?service.software:Array.from(sw).join(' · ')) || 'Listener unknown';
                el(meta,'small','',sub);
                host.title=n.name+' · '+sub;
            });
            inspector(panel);
            var foot=el(root,'div','rr-foot'), legend=el(foot,'div','rr-legend');
            [['cve','Network exposure'],['foothold','Conditional'],['unrated','Unrated'],['permitted','Other traffic']].forEach(function (v) {
                el(legend,'span','rr-grade-'+v[0],v[1]);
            });
            el(legend,'span','rr-selected','Selected route');
            var info=el(foot,'div','rr-info');
            var hidden=rows[0].rk_filtered_hosts || rows[0].rk_hidden_hosts;
            el(info,'span','',visible.length+' of '+graph.edges.length+(graph.edges.length===1?' link':' links')+
                (remote?'':' · '+number(hidden)+(+hidden===1?' host':' hosts')+' filtered out')+
                (+rows[0].rk_capped_hosts ? ' · '+number(rows[0].rk_capped_hosts)+' beyond cap':''));
            icon(info,'clock'); el(info,'span','','Walk '+(defaults.get('walk_when')||'pending'));
            el(root,'div','rr-caution','Highlighted links show related observations in the configured firewall window. They do not prove lateral movement or a continuous session.');
            viewport.scrollLeft=sx;viewport.scrollTop=sy;
            if (source || expanded) {
                var ctrl=root.querySelector('[data-control="'+(restore || source)+'"]') || (expanded && root.querySelector('[data-control="expand"]'));
                if (ctrl) ctrl.focus({preventScroll:true});
            }
            if (source!=='resize') {
                var end=g.nodes.get(selected.to), startNode=g.nodes.get(selected.from);
                if (end.x+g.card/2>viewport.scrollLeft+viewport.clientWidth || startNode.x-g.card/2<viewport.scrollLeft)
                    viewport.scrollLeft=startNode.x-g.card/2-18;
                if (end.y+38>viewport.scrollTop+viewport.clientHeight || end.y-38<viewport.scrollTop)
                    viewport.scrollTop=end.y-viewport.clientHeight/2;
            }
        }
        // Compare only measurements for this exact destination, service and
        // transport. These counts can overlap (e.g. nested entry ranges).
        function comparison(stage) {
            var displayed=new Set(graph.edges.map(function (e) {return e.id;}));
            var peers=rows.filter(function (r) {
                return displayed.has(key(r.src,r.dst)) && r.dst===selected.dst && r.rk_p===service.rk_p &&
                    r.port_protocol===service.port_protocol && r.port_sessions!=='' && r.port_sessions!=null;
            }).sort(function (a,b) {return +b.port_sessions-Number(a.port_sessions) || a.src.localeCompare(b.src);});
            if (!peers.length) return;
            var count=peers.length;
            if (count>50) {
                peers=peers.slice(0,50);
                if (!peers.includes(service)) peers[49]=service;
            }
            var max=Math.max(1,...peers.map(function (p) {return +p.port_sessions;}));
            var block=el(stage,'div','rr-comparison');
            var heading=el(block,'div','rr-caption');
            var title=el(heading,'strong','','Traffic to '+selected.dst);
            title.title=title.textContent;
            el(heading,'span','',(service.port_protocol||'Port').toUpperCase()+' '+service.rk_p+' · sessions by source'+(count>50?' · 50 of '+count+' shown':''));
            var list=el(block,'div','rr-peers');
            var byPair=new Map(graph.edges.map(function (e) {return [e.id,e];}));
            peers.forEach(function (r) {
                var e=byPair.get(key(r.src,r.dst));
                if (!e) return;
                var b=button(list,'rr-peer',r.src+' · '+number(r.port_sessions)+' permitted sessions',function () {choose(e,r,'peer');});
                b.setAttribute('aria-pressed',String(e===selected));
                if (e===selected) b.dataset.control='peer';
                var name=el(b,'span','rr-origin');
                icon(name,e.type==='entry'?'network':'host');
                el(name,'span','',e.src);
                var scale=el(b,'span','rr-scale');
                el(scale,'span').style.width=(+r.port_sessions*100/max)+'%';
                el(b,'strong','',number(r.port_sessions));
                el(b,'span','rr-seen',r.seen);
            });
        }
        function inspector(panel) {
            var nav=el(panel,'div','rr-nav');
            el(nav,'strong','',mode==='route'?'Route connection':selected.type==='entry'?'Entry traffic':'Host to host');
            var idx=graph.edges.indexOf(selected);
            function step(delta) {choose(graph.edges[(idx+delta+graph.edges.length)%graph.edges.length],null,delta===1?'next':'prev');}
            button(nav,'rr-btn','Previous connection',function () {step(-1);},'prev').dataset.control='prev';
            el(nav,'span','',(idx+1)+' / '+graph.edges.length);
            button(nav,'rr-btn','Next connection',function () {step(1);},'next').dataset.control='next';
            var pair=el(panel,'dl','rr-pair');
            el(pair,'dt','','From');el(pair,'dd','',selected.src);
            el(pair,'dt','','To');el(pair,'dd','',selected.dst);
            var info=el(panel,'div','rr-service');
            info.setAttribute('aria-live','polite');
            if (mode==='route' && routeReport) {
                var facts=el(info,'div','rr-hop-facts');
                el(facts,'strong','',selected.only?'Specific port · '+selected.only:'Any port');
                el(facts,'div','',routeReport.details[idx]);
            }
            var caption=el(info,'div','rr-kicker');
            el(caption,'span','',mode==='route'?'Inspect one observed service':'Destination service');
            var ports=el(info,'div','rr-ports');
            selected.ports.forEach(function (r) {
                var name=(r.port_protocol||'Port').toUpperCase()+' '+r.rk_p;
                var b=button(ports,'rr-btn',name+' · '+(r.software||'unknown listener'),function () {choose(selected,r,'port');},null,name);
                b.setAttribute('aria-pressed',String(service===r));
                if (service===r) b.dataset.control='port';
            });
            el(info,'h3','',service.software||'Listener unknown');
            var tag=el(info,'div','rr-tag rr-grade-'+service.port_class);
            el(tag,'span','',labels[service.port_class]||'Other traffic');
            if (+service.kev===1) el(tag,'b','','KEV');
            var numbers=el(info,'div','rr-data');
            [[service.port_sessions,'Sessions'],[service.network_count,'Network exposure CVEs'],[service.exposure_count,'All open CVEs']].forEach(function (v) {
                var stat=el(numbers,'div');
                el(stat,'strong','',number(v[0]));el(stat,'span','',v[1]);
            });
            var when=el(info,'div','rr-time'+(+service.historic?' rr-history':''));
            el(when,'span','',+service.historic?'Historical':'Last seen');
            el(when,'b','',service.seen);
            var links=currentRoute();
            var services=links.reduce(function (n,e) {return n+e.ports.length;},0);
            el(panel,'div','rr-scope','Review includes '+links.length+' connection'+(links.length===1?'':'s')+
                ' and '+services+' service'+(services===1?'':'s')+'.');
            var actions=el(panel,'div','rr-actions');
            button(actions,'rr-review','Review route findings',function () {review(false);},null,'Review route findings');
            if (services>1) button(actions,'rr-btn','Review this service only',function () {review(true);},null,'Service only');
        }
        function mount() {
            var data=results.data();
            if (!data || !data.fields || !data.rows || !data.rows.length) return;
            rows=data.rows.map(function (values) {
                var row=Object.create(null);
                data.fields.forEach(function (f,i) {row[f.name||f]=values[i];});
                return row;
            });
            remote=false;snapshot=graph=model(rows);
            index=serviceIndex(graph.edges);
            mode='map';filters={};editorName='';
            if (!graph.edges.length) return message('No usable connection rows. Check the scheduled route searches.');
            selected=graph.edges.find(function (e) {return e.type==='host' && e.ports.length===1;}) ||
                graph.edges.find(function (e) {return e.type==='host';}) || graph.edges[0];
            service=selected.ports[0]; focused=false; mounted=true;
            draw();
        }
        function reset() {
            if (expanded) expand();
            clearReview();message('Updating the route map…');
        }
        function error() { message('Route search failed. Check search permissions and the scheduled route lookups.'); }
        manager.on('search:start',reset);
        manager.on('search:error search:fail',error);
        manager.on('search:done',function (job) {
            if (job.content && +job.content.resultCount===0)
                message('No connections match these filters. Try All permitted connections, clear the host filter or choose another entry network.');
        });
        results.on('data',mount);
        if (results.hasData()) mount();
        else if (manager.job && typeof manager.job.properties==='function' && manager.job.properties().isDone &&
                 +manager.job.properties().resultCount===0) message('No matching connections. Try another entry network or clear the host filter.');
        defaults.on('change:walk_when change:walk_delay',function () { if (mounted) draw('resize'); });
        if (window.ResizeObserver) {
            var resize=new ResizeObserver(function () { if (mounted && root.clientWidth && root.clientWidth!==lastWidth) draw('resize'); });
            resize.observe(root);
            window.addEventListener('pagehide',function () {resize.disconnect();},{once:true});
        } else window.addEventListener('resize',function () {draw('resize');});
    }
    if (typeof document==='undefined' && typeof module!=='undefined' && module.exports) module.exports={parseOrder,model,context,layout,scopeOf,routeSteps,customRoute,validateProposal,assess,cveChoices,serviceIndex,matches,matchingGraph};
    else require(['splunkjs/mvc','splunkjs/mvc/simplexml/ready!'],start);
}());
