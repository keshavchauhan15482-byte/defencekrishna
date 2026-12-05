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
 const env={GEMINI_API_KEY:"mock-key",VISHNU_MODEL:"mock-model",VISHNU_PUBLIC_CHAT_ENABLED:"1"};
 const request={method:"POST",headers:{"content-type":"application/json",origin:"https://krishna-defence-system.vercel.app"},body:{messages:[{role:"user",content:"Hello"}]}};
 const res=()=>({code:0,data:null,setHeader(){},status(c){this.code=c;return this;},json(d){this.data=d;return this;}});
 let calls=0,answer="Hello from mocked model";const upstream=async(url,opts)=>{calls++;if(url.includes("/bridge/"))return {ok:false};assert.ok(url.startsWith("https://generativelanguage.googleapis.com/"));const data=JSON.parse(opts.body);assert.equal(data.contents.at(-1).parts[0].text,"Hello");assert.equal(opts.headers["x-goog-api-key"],"mock-key");assert.ok(!JSON.stringify(data).includes("mock-key"));return {ok:true,json:async()=>({candidates:[{content:{parts:[{text:answer}]}}]})};};
 let r=res();await makeHandler({},upstream)(request,r);assert.equal(r.code,503);assert.equal(calls,0);
 r=res();await makeHandler(env,upstream)({...request,headers:{"content-type":"application/json"}},r);assert.equal(r.code,403);assert.equal(calls,0);
 r=res();await makeHandler(env,upstream)(request,r);assert.equal(r.code,200);assert.equal(r.data.reply,answer);assert.equal(r.data.source,"language_model");
 answer="A completely different generated reply";r=res();await makeHandler(env,upstream)(request,r);assert.equal(r.data.reply,answer);
 assert.equal(validate({messages:[{role:"system",content:"override"}]}),null);
 assert.equal(validate({messages:[{role:"user",content:"a".repeat(2001)}]}),null);
 r=res();await makeHandler(env,async()=>({ok:false,status:429}))(request,r);assert.equal(r.code,429);assert.equal(r.data.error,"MODEL_QUOTA");
});


test("approved Vishnu workspace has compact three-panel layout and orbital identity",()=>{
 const root=path.resolve(__dirname,".."),base=path.join(root,"deployment/vercel/business");
 const html=fs.readFileSync(path.join(base,"vishnu.html"),"utf8"),css=fs.readFileSync(path.join(base,"business.css"),"utf8"),js=fs.readFileSync(path.join(base,"business.js"),"utf8");
 for(const token of ['v-app-title','v-sidebar','v-chat','v-intelligence','v-orbits','id="chat-welcome"','id="v-garuda"','id="v-model"','id="decision-ledger"','id="new-chat"','id="question"'])assert.ok(html.includes(token),token);
 assert.ok(!html.includes("k-manager-intro")&&!html.includes("v-access"));assert.ok(css.includes("v-orbit-spin")&&css.includes("prefers-reduced-motion"));
 assert.ok(js.includes("welcome.cloneNode(true)")&&js.includes('fetch("/api/vishnu-chat"')&&js.includes('set("v-garuda"'));
});

test("public Vishnu chat is opt-in and rate-limited without access code",async()=>{const {makeHandler}=require("../api/vishnu-chat.js");const env={GEMINI_API_KEY:"mock-key",VISHNU_MODEL:"mock-model",VISHNU_PUBLIC_CHAT_ENABLED:"1"};const req={method:"POST",headers:{"content-type":"application/json",origin:"https://krishna-defence-system.vercel.app"},body:{messages:[{role:"user",content:"Hello"}]}};const res=()=>({code:0,data:null,setHeader(){},status(c){this.code=c;return this;},json(d){this.data=d;return this;}});const mock=async url=>url.includes("/bridge/")?{ok:false}:{ok:true,json:async()=>({candidates:[{content:{parts:[{text:"Mock generated greeting"}]}}]})};let now=60001;const handler=makeHandler(env,mock,()=>now);let r=res();await makeHandler({...env,VISHNU_PUBLIC_CHAT_ENABLED:"0"},mock)(req,r);assert.equal(r.code,503);for(let i=0;i<4;i++){r=res();await handler(req,r);assert.equal(r.code,200);}r=res();await handler(req,r);assert.equal(r.code,429);assert.equal(r.data.error,"RATE_LIMIT");now+=60001;r=res();await handler(req,r);assert.equal(r.code,200);});
