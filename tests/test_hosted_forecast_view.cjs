"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),cp=require("node:child_process"),path=require("node:path");
const {classify}=require("../deployment/vercel/forecast-view.js");
const t=1760000000;
const fixture=()=>({event:{cutoff_epoch_seconds:t,supported:true,trajectory:[10,20,30,40].map((h,i)=>({horizon_seconds:h,malicious_flow_probability:.1+i*.2}))},feed:{online:true,gap:false,state:"near_live",sensor_status:{state:"capturing",sensor_age_seconds:2}}});
test("forecast expires by capture timestamp and not delivery time",()=>{
 const {event,feed}=fixture();
 assert.equal(classify(event,feed,t+1).state,"ACTIVE_ADVISORY");
 assert.equal(classify(event,feed,t+20).remaining.length,2);
 assert.equal(classify(event,feed,t+40).state,"EXPIRED");
 assert.equal(classify(event,feed,t-1).state,"INVALID");
});
test("unsupported, stale, disconnected, missing and gapped forecasts cannot become active",()=>{
 for(const [change,state] of [[(e,f)=>e.supported=false,"UNSUPPORTED"],[(e,f)=>f.sensor_status.sensor_age_seconds=90,"STALE"],[(e,f)=>f.gap=null,"GAP"],[(e,f)=>f.state="stale","STALE"],[(e,f)=>f.online=false,"OFFLINE"],[(e,f)=>e.trajectory[0].malicious_flow_probability=1.5,"INVALID"]]){
  const {event,feed}=fixture();change(event,feed);const v=classify(event,feed,t+1);assert.equal(v.state,state);assert.equal(v.active,false);assert.deepEqual(v.remaining,[]);
 }
 assert.equal(classify(null,fixture().feed,t).state,"WAITING");
});
test("60 second model horizons retain actual expiry",()=>{
 const {event,feed}=fixture();event.trajectory=[60,120,180,240].map(h=>({horizon_seconds:h,malicious_flow_probability:.5}));
 assert.equal(classify(event,feed,t+239).remaining.length,1);
 assert.equal(classify(event,feed,t+240).state,"EXPIRED");
});
test("hosted build has compact-only CSS and graph policy before integration",()=>{
 const root=path.resolve(__dirname,"..");
 cp.execFileSync(process.execPath,["deployment/vercel/build_site.mjs"],{cwd:root});
 const page=fs.readFileSync(path.join(root,"public","console.html"),"utf8");
 assert.match(page,/<body[^>]*class="[^"]*hosted-compact/);
 assert.ok(page.includes('id="prediction"')&&page.includes('id="forecast-status"'));
 assert.ok(page.indexOf('/forecast-view.js')<page.indexOf('/console-integrated.js'));
 assert.ok(page.includes('/hosted-compact.css')&&page.includes('id="lab"'));
 const css=fs.readFileSync(path.join(root,"public","hosted-compact.css"),"utf8");
 assert.ok(css.includes(':not(#lab):not(#live-defence-proof)'));
 for(const file of ["console-integrated.js","hosted-mode.js","forecast-view.js"])cp.execFileSync(process.execPath,["--check",path.join(root,"public",file)]);
});

test("compact dashboard keeps actual page activity distinct and hides inactive chart",()=>{
 const root=path.resolve(__dirname,"..");
 cp.execFileSync(process.execPath,["deployment/vercel/build_site.mjs"],{cwd:root});
 const page=fs.readFileSync(path.join(root,"public","console.html"),"utf8"),css=fs.readFileSync(path.join(root,"public","hosted-compact.css"),"utf8"),js=fs.readFileSync(path.join(root,"public","console-integrated.js"),"utf8"),host=fs.readFileSync(path.join(root,"public","hosted-mode.js"),"utf8");
 assert.ok(page.includes('id="compact-request-total"')&&page.includes('id="forecast-unavailable"')&&page.includes('data-evidence-mode="real-only"'));
 assert.equal(page.includes('Open Attack Lab'),false);
 assert.ok(css.includes('data-evidence-mode="real-only"'));
 for(const id of ['blocked','patterns','mutations','observed-risk-panel','http-forecast-panel','packet-state-replay','hosted-defence-feed'])assert.ok(page.includes('id="'+id+'"'),id);
 assert.equal(css.includes('#hosted-defence-feed,#observed-risk-panel'),false);
 assert.equal(css.includes('.metrics article:has(:is(#blocked'),false);
 assert.ok(js.includes('renderActualTraffic(d.site_activity,d.server_epoch_seconds)'));
 assert.ok(js.includes('renderActualPageForecast(d.http_forecast)'));
 assert.ok(host.includes('dataset.evidenceMode!=="real-only"'));
 assert.equal(page.includes('data-archive-patterns='),false);
 assert.ok(css.includes('not([data-forecast-state="ACTIVE_ADVISORY"]) #traj-svg{display:none}'));
 assert.ok(js.includes('drawPoints(view.active?values:[])'));
 assert.ok(host.includes('count(d.total_requests)')&&host.includes('in last 24h · not attacks'));
});

test("premium graph and server receipt feed are included in hosted build",()=>{
 const root=path.resolve(__dirname,"..");
 cp.execFileSync(process.execPath,["deployment/vercel/build_site.mjs"],{cwd:root});
 const page=fs.readFileSync(path.join(root,"public","console.html"),"utf8"),js=fs.readFileSync(path.join(root,"public","console-integrated.js"),"utf8");
 for(const id of ["hosted-chart-stack","hosted-defence-feed","defence-receipts","http-forecast-area","observed-risk-area"])assert.ok(page.includes('id="'+id+'"'),id);
 assert.ok(js.includes('Event prediction: unavailable')&&js.includes('renderDefenceReceipts(d.fixture_receipts,d.fixture_risk,d.http_forecast)'));
});

test("packet readiness and archive stay scoped to packet panel",()=>{
 const root=path.resolve(__dirname,"..");
 cp.execFileSync(process.execPath,["deployment/vercel/build_site.mjs"],{cwd:root});
 const page=fs.readFileSync(path.join(root,"public","console.html"),"utf8");
 for(const id of ["packet-ai-panel","packet-readiness","packet-model-ready","packet-source-ready","packet-support-ready","packet-archive","packet-horizons","hosted-defence-feed","http-forecast-area","observed-risk-area"])assert.ok(page.includes('id="'+id+'"'),id);
});

test("historical state replay is separate from live risk",()=>{
 const root=path.resolve(__dirname,"..");
 cp.execFileSync(process.execPath,["deployment/vercel/build_site.mjs"],{cwd:root});
 const page=fs.readFileSync(path.join(root,"public","console.html"),"utf8");
 for(const id of ["packet-state-replay","packet-replay-flow","packet-replay-bytes","packet-replay-packets","packet-readiness","hosted-defence-feed","http-forecast-area"])assert.ok(page.includes('id="'+id+'"'),id);
 assert.ok(page.includes("HISTORICAL REPLAY")&&page.includes("not attack probability"));
});

test("archived memory counts are explicit and private",async()=>{const {archiveCounts}=await import("../deployment/vercel/archive_counts.mjs");assert.deepEqual(archiveCounts(JSON.stringify({learnedPatterns:[{token:"private",syntheticMutationsCount:3},{token:"private2"},{syntheticMutationsCount:-1}]})),{patterns:3,generated:3,reported:1});});

test("business landing, technology and manager workspace retain evidence boundaries",()=>{
 const root=path.resolve(__dirname,"..");cp.execFileSync(process.execPath,["deployment/vercel/build_site.mjs"],{cwd:root});
 const read=name=>fs.readFileSync(path.join(root,"public",name),"utf8");
 const home=read("home.html"),v=read("vishnu.html"),tech=read("technology.html"),consolePage=read("console.html");
 assert.ok(home.includes('id="network-globe"')&&home.includes('href="/console"'));
 for(const name of ["Garuda AI","Arjuna","Krishna","Sudarshan","Vishnu AI","Pramaan","Genesis","Trikal","Ananta","Sarthi"])assert.ok(tech.includes(name),name);
 assert.ok(v.includes("ARTIFICIAL SECURITY MANAGER")&&v.includes("RECORD-VIEWER FALLBACK")&&v.includes("Private approval ledger"));
 assert.ok(consolePage.includes('href="/vishnu"')&&consolePage.includes('data-evidence-mode="real-only"'));
 for(const name of ["business.js","manager-evidence.js"])cp.execFileSync(process.execPath,["--check",path.join(root,"public",name)]);
 const config=JSON.parse(fs.readFileSync(path.join(root,"vercel.json"),"utf8"));for(const route of ["/","/console","/technology","/vishnu","/bridge/live/events"])assert.ok(config.rewrites.some(r=>r.source===route));
});
test("manager viewer uses evidence and does not fabricate approvals",()=>{
 const E=require("../deployment/vercel/business/manager-evidence.js"),now=1760000000,d={server_epoch_seconds:now,site_activity:{total_requests:51},fixture_receipts:{source:"server_recorded_fixture_denials",scope:"synthetic_fixture_only",events:[{id:9,lane:"ARJUNA",reason:"DEMO_PORT_SCAN",status:403,decision:"DENY",observed_at:now-1,event_prediction_probability:null}]}};
 assert.match(E.answer("Explain receipt #9",d,now),/Receipt #9/);assert.match(E.answer("Explain receipt #9",d,now),/not a Vishnu approval/);
 assert.match(E.answer("Explain receipt #9",d,now+100),/unavailable/);
 assert.match(E.answer("What can Vishnu approve?",d,now),/not execution/);
 assert.match(E.answer("approve now",d,now),/Read-only/);
 assert.match(E.answer("Show page requests",d,now),/51/);
});


test("Vishnu generates replies only through configured model and never invents fallback",async()=>{
 const {makeHandler,validate}=require("../api/vishnu-chat.js");
 const env={GEMINI_API_KEY:"mock-key",VISHNU_MODEL:"mock-model",VISHNU_ACCESS_CODE:"mock-access-code-123456789"};
 const request={method:"POST",headers:{"content-type":"application/json","x-vishnu-access":env.VISHNU_ACCESS_CODE},body:{messages:[{role:"user",content:"Hello"}]}};
 const res=()=>({code:0,data:null,setHeader(){},status(c){this.code=c;return this;},json(d){this.data=d;return this;}});
 let calls=0,answer="Hello from mocked model";const upstream=async(url,opts)=>{calls++;if(url.includes("/bridge/"))return {ok:false};assert.ok(url.startsWith("https://generativelanguage.googleapis.com/"));const data=JSON.parse(opts.body);assert.equal(data.contents.at(-1).parts[0].text,"Hello");assert.equal(opts.headers["x-goog-api-key"],"mock-key");assert.ok(!JSON.stringify(data).includes(env.VISHNU_ACCESS_CODE));return {ok:true,json:async()=>({candidates:[{content:{parts:[{text:answer}]}}]})};};
 let r=res();await makeHandler({},upstream)(request,r);assert.equal(r.code,503);assert.equal(calls,0);
 r=res();await makeHandler(env,upstream)({...request,headers:{"content-type":"application/json"}},r);assert.equal(r.code,401);assert.equal(calls,0);
 r=res();await makeHandler(env,upstream)(request,r);assert.equal(r.code,200);assert.equal(r.data.reply,answer);assert.equal(r.data.source,"language_model");
 answer="A completely different generated reply";r=res();await makeHandler(env,upstream)(request,r);assert.equal(r.data.reply,answer);
 assert.equal(validate({messages:[{role:"system",content:"override"}]}),null);
 assert.equal(validate({messages:[{role:"user",content:"a".repeat(2001)}]}),null);
 r=res();await makeHandler(env,async()=>({ok:false,status:429}))(request,r);assert.equal(r.code,429);assert.equal(r.data.error,"MODEL_QUOTA");
});


test("SOC dashboard preserves actual telemetry panels and renders additional bounded views",()=>{
 const root=path.resolve(__dirname,"..");cp.execFileSync(process.execPath,["deployment/vercel/build_site.mjs"],{cwd:root});
 const read=n=>fs.readFileSync(path.join(root,"public",n),"utf8");
 const html=read("console.html"),js=read("console-integrated.js"),css=read("business-console.css");
 for(const id of ["score","blocked","patterns","mutations","observed-risk-line","http-forecast-line","packet-replay-flow","defence-receipts","soc-gauge-arc","soc-traffic-bars","soc-lane-bars","soc-topology","soc-health","soc-last-sync"]){
   assert.equal(html.split('id="'+id+'"').length-1,1,id);
 }
 assert.ok(html.includes("ARCHITECTURE / NOT LIVE ASSET INVENTORY"));
 assert.ok(js.includes("socRender(d,performance.now()-socStarted)")&&js.includes("socRender(null)")&&js.includes("socGauge(false)")&&js.includes("socGauge(true,risk)"));
 assert.ok(css.includes("grid-template-columns:repeat(12,minmax(0,1fr))"));
 cp.execFileSync(process.execPath,["--check",path.join(root,"public","console-integrated.js")]);
});


test("SOC packet panel is outside HTTP stack and manual fixture checks stay separate",()=>{
 const root=path.resolve(__dirname,"..");cp.execFileSync(process.execPath,["deployment/vercel/build_site.mjs"],{cwd:root});
 const read=n=>fs.readFileSync(path.join(root,"public",n),"utf8");
 const html=read("console.html"),css=read("business-console.css"),hosted=read("hosted-mode.js");
 assert.ok(html.includes('</div><article class="panel chart-panel" id="packet-ai-panel">'));
 assert.ok(html.includes('</article><aside class="panel" id="hosted-defence-feed">'));
 for(const id of ["traj-svg","soc-fixture-form","soc-fixture-input","soc-test-http","soc-test-lane","soc-test-decision"])assert.equal(html.split('id="'+id+'"').length-1,1,id);
 assert.ok(html.includes('maxlength="512"')&&html.includes("Live risk forecast"));
 assert.ok(css.includes("#prediction #traj-svg{display:block!important")&&css.includes('visibility:hidden'));
 const fixture=hosted.slice(hosted.indexOf("function bindSocFixtureLab()"),hosted.indexOf("function boot(){"));
 assert.ok(fixture.includes('"/api/security-check?record="+encodeURIComponent(record)'));
 assert.ok(fixture.includes('credentials:"omit"')&&fixture.includes('response.status===403'));
 for(const forbidden of ["incrementVerifiedFixtureBlocks(","setLiveScore(","pushLivePoint(","animateMetric("])assert.equal(fixture.includes(forbidden),false,forbidden);
 cp.execFileSync(process.execPath,["--check",path.join(root,"public","hosted-mode.js")]);
});


test("observed fixture feedback updates distinct risk instruments and review KPIs from backend",()=>{
 const root=path.resolve(__dirname,"..");cp.execFileSync(process.execPath,["deployment/vercel/build_site.mjs"],{cwd:root});
 const read=n=>fs.readFileSync(path.join(root,"public",n),"utf8");
 const html=read("console.html"),js=read("console-integrated.js"),hosted=read("hosted-mode.js");
 for(const id of ["soc-risk-line","soc-risk-area","soc-risk-dots","soc-observed-arc","soc-observed-value","soc-recent-blocks","soc-test-patterns","soc-anomaly-patterns","soc-test-revisions","soc-last-test","soc-gauge-arc","traj-svg"])assert.equal(html.split('id="'+id+'"').length-1,1,id);
 const observed=js.slice(js.indexOf("function socObserved(d)"),js.indexOf("function socRender(d,latency)"));
 for(const marker of ["observed_fixture_http_index","authenticated_fixture_pattern_memory_v1","server_recorded_fixture_denials","r.is_prediction===false","m.model_retrained===false","plotPremium","fixtureRiskSamples=[]"])assert.ok(observed.includes(marker),marker);
 for(const forbidden of ["setLiveScore(","socGauge(","pushLivePoint(","text('blocked'","text('patterns'"])assert.equal(observed.includes(forbidden),false,forbidden);
 assert.ok(hosted.includes('if(recorded)document.dispatchEvent(new CustomEvent("krishna:fixture-recorded"))'));
 assert.ok(js.includes("fixtureRefreshQueued=true")&&js.includes("queueMicrotask(pollLive)"));
 cp.execFileSync(process.execPath,["--check",path.join(root,"public","console-integrated.js")]);
});


test("observed gauge, graph and review counters follow validated snapshots and clear on outage",()=>{
 const vm=require("node:vm"),js=fs.readFileSync(path.resolve(__dirname,"../garuda_v3/ui/console-integrated.js"),"utf8");
 const src=js.slice(js.indexOf("let fixtureRiskSamples=[]"),js.indexOf("function socRender(d,latency)"));
 const values={},arc={},plots=[];
 const context=vm.createContext({$:()=>({setAttribute:(k,v)=>arc[k]=v}),text:(k,v)=>values[k]=v,plotPremium:(id,pts)=>plots.push(pts.length)});
 vm.runInContext(src+";globalThis.run=socObserved",context);
 const snap=(score,at,profiles,events)=>({server_epoch_seconds:at,fixture_risk:{source:"observed_fixture_http_index",is_prediction:false,automatic_containment:false,score,observed_at:at,denials_recent_minute_buckets:events.length},fixture_receipts:{source:"server_recorded_fixture_denials",scope:"synthetic_fixture_only",automatic_containment:false,events},pattern_memory:{source:"authenticated_fixture_pattern_memory_v1",scope:"synthetic_fixture_only",automatic_containment:false,model_retrained:false,patterns_saved:profiles.length,candidate_revisions:0,profiles}});
 context.run(snap(0,1000,[],[]));assert.equal(values["soc-observed-value"],"0");assert.equal(arc["stroke-dasharray"],"0 100");
 context.run(snap(23,1005,[{lane:"KRISHNA"}],[{id:1,status:403,decision:"DENY",lane:"KRISHNA"}]));
 assert.equal(values["soc-observed-value"],"23");assert.equal(arc["stroke-dasharray"],"23 100");assert.equal(plots.at(-1),2);assert.equal(values["soc-recent-blocks"],"1");assert.equal(values["soc-test-patterns"],"1");assert.equal(values["soc-anomaly-patterns"],"1");
 context.run(null);assert.equal(values["soc-observed-value"],"—");assert.equal(values["soc-test-patterns"],"—");assert.equal(plots.at(-1),0);
});


test("SOC primary observed instruments remain separate from expandable production evidence",()=>{
 const root=path.resolve(__dirname,"..");cp.execFileSync(process.execPath,["deployment/vercel/build_site.mjs"],{cwd:root});
 const read=n=>fs.readFileSync(path.join(root,"public",n),"utf8");
 const html=read("console.html"),js=read("console-integrated.js"),css=read("business-console.css");
 for(const id of ["soc-production-metrics","soc-packet-details","soc-packet-gauge-content","soc-packet-gauge-wait","soc-risk-kpi","soc-risk-start","score","blocked","patterns","mutations","soc-observed-value","traj-svg"])assert.equal(html.split('id="'+id+'"').length-1,1,id);
 const metrics=html.slice(html.indexOf('<section class="metrics">'),html.indexOf('</section>',html.indexOf('<section class="metrics">')));
 assert.ok(metrics.indexOf('id="soc-test-patterns"')<metrics.indexOf('id="soc-production-metrics"'));
 assert.ok(metrics.indexOf('id="blocked"')>metrics.indexOf('id="soc-production-metrics"'));
 assert.ok(js.includes('socGauge(true,risk);\n   text(\'live-state\',\'SUPPORTED · ADVISORY ONLY\')'));
 assert.ok(js.includes("r.observed_at-fixtureRiskSamples[0].at")&&js.includes('text("soc-risk-start"'));
 assert.ok(css.includes('#prediction:not([data-forecast-state="ACTIVE_ADVISORY"]) #soc-packet-gauge-content{display:none}'));
});
