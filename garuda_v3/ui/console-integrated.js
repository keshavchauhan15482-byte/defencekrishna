(()=>{
'use strict';
const $=id=>document.getElementById(id);
const scenarios=[['syn_flood','SYN Flood','Reviewed known replay'],['port_scan','Port Scan','Reconnaissance route'],['lateral_smb','SMB Lateral','East-west route'],['burst_ddos','DDoS Burst','Volumetric route'],['dns_tunnel','DNS Tunnel','Unknown triage'],['c2_beacon','C2 Beacon','Temporal anomaly route'],['exfil_spike','Exfil Spike','Egress anomaly route'],['clean_baseline','Clean Baseline','Recorded baseline']];
const routes={arjuna:'ARJUNA · REVIEWED KNOWN MEMORY',krishna:'KRISHNA · UNKNOWN FORECAST TRIAGE',sudarshana:'SUDARSHANA'};
const MAX_POINTS=48;
const MOTION_MS=220;
const SENSOR_POLL_MS=IS_HOSTED_POLL_INTERVAL();
function IS_HOSTED_POLL_INTERVAL(){return document.getElementById('hosting-boundary')?5000:2600;}
// Vercel runs only a cloud telemetry relay; the local Python model endpoints
// (/bridge/status, /bridge/response) must not be checked as cloud health.
const IS_HOSTED_RELAY=!!document.getElementById('hosting-boundary');
const REAL_EVIDENCE_ONLY=$('hosting-boundary')?.dataset.evidenceMode==='real-only';
let busy=false,points=[],threats=0,blocks=0,rows=0;
let liveTimer=null;
let hasLiveTarget=false;
let lastLiveValue=0;
let targetLiveValue=0;
let lastFutureText='Waiting for forecast horizons…';
let liveCursor=0,livePollBusy=false;
let lastSensorForecast=null;
let hostedForecastEvent=null,hostedFeed=null,hostedClock=null,hostedClockAt=0;
let observedRiskHistory=[];
let lastReceiptSignature=null;
function plotPremium(id,points,color){
 const line=$(id+'-line'),area=$(id+'-area'),dots=$(id+'-dots');
 if(!line||!area||!dots)return;
 const path=points.map((p,i)=>(i?'L':'M')+p.x.toFixed(2)+' '+p.y.toFixed(2)).join(' ');
 line.setAttribute('d',path);
 area.setAttribute('d',points.length>1?path+' L'+points.at(-1).x.toFixed(2)+' 98 L'+points[0].x.toFixed(2)+' 98 Z':'');
 dots.replaceChildren();
 const ns='http://www.w3.org/2000/svg';
 for(const p of points){
  const c=document.createElementNS(ns,'circle');c.setAttribute('cx',p.x);c.setAttribute('cy',p.y);
  c.setAttribute('r',p===points.at(-1)?'3.8':'2.3');c.setAttribute('fill',color);c.setAttribute('stroke','#101722');c.setAttribute('stroke-width','1');
  const t=document.createElementNS(ns,'title');t.textContent=p.label;c.append(t);dots.append(c);
 }
}
const RECEIPT_LABELS={DEMO_SYN_FLOOD:'SYN Flood · demo policy',DEMO_PORT_SCAN:'Port Scan · demo policy',DEMO_LATERAL_SMB:'SMB Lateral · demo policy',DEMO_DDOS_BURST:'DDoS Burst · demo policy',DEMO_DNS_TUNNEL:'DNS Tunnel · demo policy',DEMO_C2_BEACON:'C2 Beacon · demo policy',DEMO_EXFIL_SPIKE:'Exfil Spike · demo policy',SQLI_SIGNATURE:'SQL injection signature',XSS_SIGNATURE:'Cross-site scripting signature',TRAVERSAL_SIGNATURE:'Path traversal signature',COMMAND_SIGNATURE:'Command injection signature',HISTORICAL_DANGER_PATTERN:'Known danger pattern',STRUCTURAL_ANOMALY_REVIEW:'Structural anomaly',HISTORICAL_STRUCTURE_REVIEW:'Historical structural anomaly',FIXTURE_SCOPE_DENIED:'Restricted dummy-record access',UNSPECIFIED_RULE:'Guard rule · reason unavailable'};
function renderPatternMemory(d){

 const valid=d?.source==='authenticated_fixture_pattern_memory_v1'&&d.scope==='synthetic_fixture_only'&&d.model_retrained===false&&d.automatic_containment===false&&Number.isSafeInteger(d.patterns_saved)&&Number.isSafeInteger(d.candidate_revisions)&&Array.isArray(d.profiles);
 const archive=$('pattern-memory-panel')?.dataset;
 const legacy=Number(archive?.archivePatterns),generated=Number(archive?.archiveGenerated),reported=Number(archive?.archiveReported);
 const hasArchive=Number.isSafeInteger(legacy)&&legacy>=0&&Number.isSafeInteger(generated)&&generated>=0&&Number.isSafeInteger(reported)&&reported>=0&&reported<=legacy;
 if(REAL_EVIDENCE_ONLY){
  text('patterns','—');text('mutations','—');
  const root=$('pattern-memory-profiles');if(!root)return;
  root.replaceChildren();
  text('pattern-memory-status',valid?'TEST-ROUTE REVIEW RECORDS':'Production learning unavailable');
  const note=document.createElement('p');note.className='muted';
  note.textContent=valid?d.patterns_saved+' persisted test-route review categories · '+d.candidate_revisions+' review revisions. Not learned production patterns or validated model mutations.':'No verified review snapshot. No production counts inferred.';
  root.append(note);
  if(valid)for(const entry of d.profiles.slice(0,6)){
   const row=document.createElement('article');row.className='defence-receipt';
   const title=document.createElement('strong');title.textContent=(RECEIPT_LABELS[entry.reason]||'Test-route category')+' · v'+entry.version;
   const meta=document.createElement('p');meta.className='receipt-meta';meta.textContent=entry.lane+' · '+entry.confirmations+' recorded confirmations · test-route review only';
   row.append(title,meta);root.append(row);
  }
  return;
 }
 text('patterns',hasArchive?legacy:(valid?d.patterns_saved:'—'));
 text('mutations',hasArchive?generated:(valid?d.candidate_revisions:'—'));
 const p=$('patterns')?.closest('article'),m=$('mutations')?.closest('article');
 if(p?.querySelector('label'))p.querySelector('label').textContent='PATTERNS SAVED';
 if(m?.querySelector('label'))m.querySelector('label').textContent=hasArchive?'ARCHIVED MUTATIONS GENERATED':'CANDIDATE MUTATIONS';
 if(p?.querySelector('small'))p.querySelector('small').textContent=(hasArchive?'Archived learned entries · ':'')+(valid?d.patterns_saved+' live demo categories':'Live memory unavailable');
 if(m?.querySelector('small'))m.querySelector('small').textContent=(hasArchive?'Recorded generation count · ':'')+(valid?d.candidate_revisions+' live review revisions':'Live revisions unavailable');
 const root=$('pattern-memory-profiles');if(!root)return;
 root.replaceChildren();
 text('pattern-memory-status',valid?'SHADOW · '+d.patterns_saved+' patterns':'Unavailable');
 if(!valid||!d.profiles.length){const n=document.createElement('p');n.className='muted';n.textContent=valid?'Run a demo scenario to record its first pattern.':'No verified learning snapshot.';root.append(n);return;}
 for(const entry of d.profiles.slice(0,6)){
  const row=document.createElement('article');row.className='defence-receipt';
  const title=document.createElement('strong');title.textContent=(RECEIPT_LABELS[entry.reason]||'Fixture category')+' · v'+entry.version;
  const detail=document.createElement('p');detail.className='receipt-meta';detail.textContent=entry.lane+' · '+entry.confirmations+(entry.confirmations===8?'+':'')+' confirmations · '+entry.review_state;
  row.append(title,detail);root.append(row);
 }
}
function renderDefenceReceipts(d,risk,forecast){
 const root=$('defence-receipts');if(!root)return;
 const ok=d?.source==='server_recorded_fixture_denials'&&d.scope==='synthetic_fixture_only'&&Array.isArray(d.events)&&d.events.length<=12;
 text('defence-feed-status',ok?'Recorded test-route receipts':'Unavailable');
 const obs=risk?.is_prediction===false&&Number.isSafeInteger(risk.score)?risk.score+'/100':'Unavailable';
 const projected=forecast?.is_attack_probability===false&&Number.isSafeInteger(forecast.score)?forecast.score+'/100':'Unavailable';
 text('defence-feed-context',REAL_EVIDENCE_ONLY?'Confirmed production incidents: unavailable · '+(ok?d.events.length+' recent test-route receipts (bounded list, not total)':'receipt source unavailable'):'Current global observed risk: '+obs+' · conditional HTTP +60s: '+projected+' (not tied to any event)');
 const sig=ok?JSON.stringify(d.events):'offline';
 if(sig===lastReceiptSignature)return;lastReceiptSignature=sig;root.replaceChildren();
 if(!ok||!d.events.length){const p=document.createElement('p');p.className='muted';p.textContent=ok?'No recorded fixture denials in the last 30 minutes.':'Receipt feed unavailable; no block claim.';root.append(p);return;}
 for(const e of d.events){
  if(!Object.hasOwn(RECEIPT_LABELS,e.reason)||!['ARJUNA','KRISHNA','SUDARSHAN'].includes(e.lane)||e.decision!=='DENY'||e.status!==403)continue;
  const card=document.createElement('article');card.className='defence-receipt';card.dataset.lane=e.lane;
  const title=document.createElement('div');title.className='receipt-title';
  const name=document.createElement('span');name.textContent=RECEIPT_LABELS[e.reason];
  const badge=document.createElement('span');badge.className='receipt-denied';badge.textContent=REAL_EVIDENCE_ONLY?'TEST ROUTE · 403':'BLOCKED · 403';title.append(name,badge);
  const meta=document.createElement('p');meta.className='receipt-meta';meta.textContent='By '+e.lane+' · '+new Date(e.observed_at*1000).toLocaleTimeString()+' · receipt #'+e.id;
  const prediction=document.createElement('p');prediction.className='receipt-prediction';prediction.textContent='Event prediction: unavailable · no verified correlation';
  card.append(title,meta,prediction);root.append(card);
 }
}

// Reuse the premium perspective chart for actual page counts, not fixture risk.
function pageAxis(id,max){
 const svg=$(id+'-panel')?.querySelector('svg');
 if(!svg)return;
 const ticks=svg.querySelectorAll('g[text-anchor="end"] text');
 ticks.forEach((t,i)=>t.textContent=String(Number((max*(4-i)/4).toFixed(2))));
}
function renderActualTraffic(d,at){
 const valid=d?.source==='first_party_page_requests'&&d.is_model_input===false&&Number.isSafeInteger(d.requests_5m)&&d.requests_5m>=0&&Number.isFinite(at);
 if(!valid){text('observed-risk-score','—');text('observed-risk-state','Unavailable');text('observed-risk-detail','No verified observation');observedRiskHistory=[];pageAxis('observed-risk',0);plotPremium('observed-risk',[],'#39d5ff');return;}
 text('observed-risk-score',String(d.requests_5m));text('observed-risk-state','Persisted page counts');
 text('observed-risk-detail','Rolling five minutes · not attacks');
 if(observedRiskHistory.at(-1)?.at!==at)observedRiskHistory.push({at,score:d.requests_5m});
 observedRiskHistory=observedRiskHistory.filter(p=>p.at>=at-180&&p.at<=at).slice(-36);
 const max=Math.max(4,...observedRiskHistory.map(p=>Math.ceil(p.score/4)*4));
 pageAxis('observed-risk',max);
 plotPremium('observed-risk',observedRiskHistory.map(p=>({x:424-(at-p.at)*390/180,y:98-p.score/max*88,label:new Date(p.at*1000).toLocaleTimeString()+' · '+p.score+' recorded requests'})),'#39d5ff');
}
function renderActualPageForecast(d){
 const valid=d?.source==='recorded_http_traffic_forecast_v1'&&d.is_attack_probability===false&&Array.isArray(d.trajectory)&&d.trajectory.length===4&&d.trajectory.every(p=>Number.isFinite(p.expected_page_requests)&&p.expected_page_requests>=0&&Number.isFinite(p.horizon_seconds));
 if(!valid){text('http-forecast-score','—');text('http-forecast-status','Unavailable');text('http-forecast-detail','Insufficient history or offline');text('http-forecast-points','Waiting for fresh recorded history.');text('http-forecast-audit','Not an attack prediction.');pageAxis('http-forecast',0);plotPremium('http-forecast',[],'#ff985d');return;}
 const points=d.trajectory,max=Math.max(4,...points.map(p=>Math.ceil(p.expected_page_requests/4)*4));
 pageAxis('http-forecast',max);
 text('http-forecast-score',String(points[0].expected_page_requests));text('http-forecast-detail','Expected page requests · not attacks');
 text('http-forecast-status',d.method.toUpperCase()+' · experimental');
 text('http-forecast-points',points.map(p=>'+'+p.horizon_seconds+'s: '+p.expected_page_requests+' expected requests').join('  |  '));
 text('http-forecast-audit',d.history_minutes+' closed minutes · '+d.audit_samples+' historical comparisons · EWMA MAE '+d.ewma_mae+' vs persistence '+d.persistence_mae+'. Traffic count estimate only.');
 plotPremium('http-forecast',points.map(p=>({x:34+(p.horizon_seconds-60)*390/240,y:98-p.expected_page_requests/max*88,label:'+'+p.horizon_seconds+'s · '+p.expected_page_requests+' expected requests'})),'#ff985d');
}
function renderHttpForecast(d){
 const valid=d?.source==='recorded_http_traffic_forecast_v1'&&d.condition==='no_new_fixture_denials'&&d.is_attack_probability===false&&Number.isSafeInteger(d.score)&&Array.isArray(d.trajectory)&&d.trajectory.length===4;
 if(!valid){text('http-forecast-score','—');text('http-forecast-status','Unavailable');text('http-forecast-detail','Insufficient history or offline');text('http-forecast-points','Waiting for fresh recorded history.');text('http-forecast-audit','Not an attack probability.');plotPremium('http-forecast',[],'#ff985d');return;}
 text('http-forecast-score',String(d.score));text('http-forecast-detail','Conditional · no new fixture denials');
 text('http-forecast-status',d.method.toUpperCase()+' · experimental');
 text('http-forecast-points',d.trajectory.map(p=>'+'+p.horizon_seconds+'s: '+p.conditional_index+'/100 · '+p.expected_page_requests+' expected page requests').join('  |  '));
 text('http-forecast-audit',d.history_minutes+' closed minutes · '+d.audit_samples+' historical one-step comparisons · EWMA MAE '+d.ewma_mae+' vs persistence '+d.persistence_mae+'. Conditional on no new fixture denials; not an attack probability.');
 plotPremium('http-forecast',d.trajectory.map(p=>({x:34+(p.horizon_seconds-60)*390/240,y:98-p.conditional_index*.88,label:'+'+p.horizon_seconds+'s: '+p.conditional_index+'/100 conditional index'})),'#ff985d');
}
function renderObservedRisk(d){
 const valid=d?.source==='observed_fixture_http_index'&&d.is_prediction===false&&Number.isSafeInteger(d.score)&&d.score>=0&&d.score<=100;
 if(!valid){text('observed-risk-score','—');text('observed-risk-state','Unavailable');text('observed-risk-detail','No verified observation');observedRiskHistory=[];plotPremium('observed-risk',[],'#39d5ff');return;}
 text('observed-risk-score',String(d.score));text('observed-risk-state',d.score>=35?'Elevated fixture activity':'Low observed fixture activity');text('observed-risk-detail',d.denials_recent_minute_buckets+' recent fixture denials · not prediction');
 if(!Number.isFinite(d.observed_at))return;
 if(observedRiskHistory.at(-1)?.at!==d.observed_at)observedRiskHistory.push({at:d.observed_at,score:d.score});
 observedRiskHistory=observedRiskHistory.filter(p=>p.at>=d.observed_at-180&&p.at<=d.observed_at).slice(-36);
 plotPremium('observed-risk',observedRiskHistory.map(p=>({x:424-(d.observed_at-p.at)*390/180,y:98-p.score*.88,label:new Date(p.at*1000).toLocaleTimeString()+' · '+p.score+'/100 observed index'})),'#39d5ff');
}
let scanPhase=0;
const metricAnimations=new Map();

function text(id,value){const el=$(id);if(el)el.textContent=value}
async function api(path,body){const r=await fetch(path,body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{cache:'no-store',signal:AbortSignal.timeout(25000)});const d=await r.json();if(!r.ok)throw Error(d.error||'Runtime unavailable');return d}

function feed(title,detail){
 const root=$('feed');if(!root)return;
 if(!root.querySelector('.feed-item'))root.replaceChildren();
 const e=document.createElement('div');e.className='feed-item';
 const b=document.createElement('b'),s=document.createElement('small');
 b.textContent=title;s.textContent=detail;e.append(b,s);root.prepend(e);
 while(root.children.length>16)root.lastChild.remove();
}

function clampRisk(value){return Math.max(0,Math.min(100,Number(value)||0))}
function formatMetric(value,decimals,suffix){return (decimals?value.toFixed(decimals):String(Math.round(value)))+suffix}
function animateMetric(id,target,{decimals=0,suffix=''}={}){
 const el=$(id);if(!el)return;
 const numeric=Number(target);
 if(!Number.isFinite(numeric)){
  const existing=metricAnimations.get(id);if(existing)existing.cancelled=true;
  metricAnimations.delete(id);el.textContent=String(target);return;
 }
 const raw=Number.parseFloat(el.textContent.replace('%',''));
 const start=Number.isFinite(raw)?raw:numeric;
 const previous=metricAnimations.get(id);if(previous)previous.cancelled=true;
 if(Math.abs(numeric-start)<1e-9){el.textContent=formatMetric(numeric,decimals,suffix);return;}
 const state={cancelled:false};metricAnimations.set(id,state);
 const t0=performance.now(),duration=520;
 const step=now=>{
  if(state.cancelled)return;
  const t=Math.min(1,(now-t0)/duration),ease=1-Math.pow(1-t,3),value=start+(numeric-start)*ease;
  el.textContent=formatMetric(value,decimals,suffix);
  el.classList.toggle('counter-tick',t<1);
  if(t<1)requestAnimationFrame(step);else{metricAnimations.delete(id);el.classList.remove('counter-tick');}
 };
 requestAnimationFrame(step);
}

function drawPoints(series){
 const line=$('line'),area=$('area');if(!line||!area)return;
 if(!series.length){line.setAttribute('d','');area.setAttribute('d','');const point=$('live-point');if(point)point.style.opacity='0';return;}
 // Each plotted point is a model estimate. Stretch the four REAL forecast
 // horizons across the width instead of leaving a single dot at the edge.
 const denom=Math.max(1,series.length-1);
 const xy=series.map((v,i)=>[40+i*740/denom,230-clampRisk(v)*2]);
 const path=xy.map((p,i)=>(i?'L':'M')+p.join(' ')).join(' ');
 line.setAttribute('d',path);
 area.setAttribute('d',path+' L'+xy.at(-1)[0]+' 230 L'+xy[0][0]+' 230Z');
 const point=$('live-point');
 if(point){const p=xy.at(-1);point.setAttribute('cx',p[0]);point.setAttribute('cy',p[1]);point.style.opacity='1';}
}

// No fake prefilled model scores are allowed on Vercel.
function seedLiveGraph(value){if(!IS_HOSTED_RELAY){points=Array(MAX_POINTS).fill(clampRisk(value));drawPoints(points)}}
function pushLivePoint(value){points.push(clampRisk(value));if(points.length>MAX_POINTS)points=points.slice(-MAX_POINTS);drawPoints(points)}
function setLiveScore(value){const v=clampRisk(value);text('score',v.toFixed(1)+'%');text('chart-score',v.toFixed(1))}
function updateScanBeam(){
 scanPhase=(scanPhase+0.018)%1;
 const beam=$('scan-line');if(!beam)return;
 const x=40+scanPhase*740;beam.setAttribute('x1',x.toFixed(1));beam.setAttribute('x2',x.toFixed(1));
}

function liveStatus(){
 if(!hasLiveTarget)return 'Scanning network state';
 if(targetLiveValue>=75)return 'Elevated forecast · scanning next state';
 if(targetLiveValue>=40)return 'Temporal drift · evaluating progression';
 return 'Baseline watch · scanning next state';
}

function startLiveGraph(){
 if(liveTimer)return;
 liveTimer=setInterval(()=>{
  updateScanBeam();
  if(document.hidden||!hasLiveTarget)return;
  // Moving the scan decoration must not manufacture new measurements.
  // Graph points are appended only when a distinct sensor event arrives.
 },MOTION_MS);
}

function render(f,source='lab'){
 const trajectory=f.trajectory||[];
 const values=trajectory.map(p=>Number(p.malicious_flow_probability)*100).filter(Number.isFinite);
 if(!values.length){text('future','Insufficient evidence: no forecast returned');return null;}
 const risk=clampRisk(Math.max(...values));
 lastFutureText='MODEL OUTPUT · future horizons: '+values.map((v,i)=>'+'+String(trajectory[i].horizon_seconds)+'s '+clampRisk(v).toFixed(1)+'%').join('  ·  ');
 text('future',lastFutureText);
 // The global gauge and timeline belong exclusively to real capture events.
 if(source==='sensor'){
  targetLiveValue=risk;
  hasLiveTarget=true;
  lastLiveValue=risk;
  setLiveScore(risk);
   socGauge(true,risk);
  if(IS_HOSTED_RELAY)drawPoints(values);
  else pushLivePoint(risk);
 }
 return risk;
}

function locked(v){document.querySelectorAll('.attack,#campaign').forEach(b=>b.disabled=v)}

async function run(key){
 if(busy){text('progress','Please wait for the current forecast, then retry.');return;}
 busy=true;locked(true);
 const scenario=scenarios.find(s=>s[0]===key),name=scenario?scenario[1]:key;
 text('progress','Processing '+name+'…');
 try{
  const d=await api('/bridge/simulate',{scenario:key});
  const f=d.forecast||{},signal=f.defence_signal||{},risk=render(f);
  if(f.alert){threats+=1;animateMetric('threats',threats);}
  let confirmed=false;
  if(d.lab){
   const pr=await fetch('/bridge/lab/probe',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ticket:d.lab.ticket})});
   const proof=await pr.json();confirmed=pr.status===403&&proof.enforcement_confirmed===true;
  }
  await counters();
  if(confirmed){blocks+=1;animateMetric('blocked',blocks);}
  const outcome=confirmed?'LOCAL HTTP BLOCK CONFIRMED (403)':signal.sudarshana==='signed_policy_published'?'POLICY PUBLISHED — enforcement not confirmed':risk!==null&&risk>=75?'HIGH RISK — containment requires backend authorization':f.alert?'MODEL ALERT — routed for review':'NO MODEL ALERT';
  const attrs=f.explanation?.feature_attributions||[];
  const why=attrs.slice(0,3).map(a=>a.feature).join(', ')||'No feature attribution available';
  const route=routes[signal.route]||'GARUDA · MONITOR';
  feed(name+' · '+(risk===null?'—':risk.toFixed(1)+'%'),route+' / '+outcome);
  if(!rows++)$('events').replaceChildren();
  const tr=document.createElement('tr');
  for(const value of [new Date().toLocaleTimeString()+' / '+name,risk===null?'—':risk.toFixed(1)+'%',route,outcome+' · Driving features: '+why+' · '+(signal.sudarshana||'standby')]){const td=document.createElement('td');td.textContent=value;tr.append(td)}
  $('events').prepend(tr);while($('events').children.length>100)$('events').lastChild.remove();
  text('progress',name+' complete. '+outcome);
 }catch(e){text('progress',e.message);feed('Test could not complete',e.message)}
 finally{busy=false;locked(false)}
}

async function replay(){
 if(busy)return;
 busy=true;
 try{
  const d=await api('/bridge/replay?scenario=standard');
  if(d.forecast)render(d.forecast,'replay');
  text('mode','RECORDED DEMO · NOT LIVE');
  text('live-sensor-message','Recorded replay displayed in forecast details. It is not live traffic.');
 }catch(e){
  text('live-sensor-message','Recorded replay unavailable: '+e.message);
 }finally{busy=false}
}

function renderPacketReplay(d){
 const valid=d?.source==='fixed_historical_packet_state_inference'&&d.mode==='REPLAY_ONLY'&&d.live===false&&d.risk_validated===false&&Array.isArray(d.last_observed)&&Array.isArray(d.trajectory)&&d.trajectory.length===4;
 text('packet-replay-status',valid?'REPLAY · NOT LIVE':'Replay unavailable');
 for(const [i,key] of ['flow','bytes','packets'].entries()){
   const values=valid?[d.last_observed[i],...d.trajectory.map(p=>p.state[i])]:[];
   $('packet-replay-'+key)?.setAttribute('d',values.map((v,j)=>(j?'L':'M')+(35+j*96.25)+' '+(98-v*88)).join(' '));
 }
 text('packet-replay-note',valid?'Historical capture '+new Date(d.capture_cutoff*1000).toLocaleString()+' · 480s observed history · actual cloud GNN + LSTM state inference. Risk model failed development validation; no live attack probability or enforcement.':'Fixed historical state replay unavailable. Live packet prediction remains withheld.');
}

/* Additional hosted SOC panels. Data is projected from the same real feed.
 * No simulated values, no extra polling, no changes to enforcement. */
let socSamples=[];
function socSvg(tag,attrs={},label){const e=document.createElementNS("http://www.w3.org/2000/svg",tag);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,String(v));if(label!==undefined)e.textContent=label;return e;}
function socBars(id,items,palette){
 const root=$(id);if(!root)return;root.replaceChildren();if(!items.length)return;
 const max=Math.max(1,...items.map(p=>p.value)),step=372/items.length,w=Math.min(38,step*.58),base=143;
 for(let i=0;i<=4;i++){const y=base-i*27;root.append(socSvg("path",{d:"M46 "+y+"H418",stroke:"#7898c0",opacity:".18"}),socSvg("text",{x:39,y:y+4,fill:"#98accb","font-size":10,"text-anchor":"end"},String(Number((max*i/4).toFixed(2)))));}
 root.append(socSvg("path",{d:"M46 143L36 153H408L418 143",fill:"#263e6329",stroke:"#5174a33d"}));
 items.forEach((p,i)=>{const x=46+step*i+(step-w)/2,h=p.value/max*108,y=base-h,c=palette[i%palette.length],g=socSvg("g");
 const title=socSvg("title",{},p.label+" · "+p.value);g.append(title);
 if(p.value>0){g.append(socSvg("rect",{x,y,width:w,height:h,fill:c,opacity:".8",rx:1}),socSvg("path",{d:"M"+x+" "+y+"l6 -5h"+w+"l-6 5Z",fill:"#c0e8ff",opacity:".85"}),socSvg("path",{d:"M"+(x+w)+" "+y+"l6 -5v"+h+"l-6 5Z",fill:c,opacity:".38"}));}
 else g.append(socSvg("path",{d:"M"+x+" "+base+"h"+w,stroke:c,"stroke-width":2}));
 if(items.length<=5||i===0||i===items.length-1||i%4===0)g.append(socSvg("text",{x:x+w/2,y:168,fill:"#a4b7d2","font-size":items.length<=5?11:9,"text-anchor":"middle"},p.short));
 root.append(g);});
}

let fixtureRiskSamples=[],fixtureRefreshQueued=false;
function socObserved(d){
 if(!$("soc-risk-line"))return;
 const r=d?.fixture_risk,at=d?.server_epoch_seconds;
 const ok=Number.isFinite(at)&&r?.source==="observed_fixture_http_index"&&r.is_prediction===false&&r.automatic_containment===false&&Number.isSafeInteger(r.score)&&r.score>=0&&r.score<=100&&Number.isFinite(r.observed_at)&&Math.abs(at-r.observed_at)<60&&Number.isSafeInteger(r.denials_recent_minute_buckets)&&r.denials_recent_minute_buckets>=0;
 if(ok){
  if(fixtureRiskSamples.at(-1)?.at!==r.observed_at)fixtureRiskSamples.push({at:r.observed_at,score:r.score});
  fixtureRiskSamples=fixtureRiskSamples.filter(x=>x.at>=r.observed_at-180&&x.at<=r.observed_at).slice(-48);
 }else fixtureRiskSamples=[];
 const span=ok&&fixtureRiskSamples.length>1?Math.max(1,r.observed_at-fixtureRiskSamples[0].at):0;
 plotPremium("soc-risk",fixtureRiskSamples.map(x=>({x:span?424-(r.observed_at-x.at)*390/span:424,y:98-x.score*.88,label:new Date(x.at*1000).toLocaleTimeString()+" · "+x.score+"/100 observed fixture index"})),"#f7b67e");
 text("soc-risk-start",span?"−"+Math.round(span)+"s":ok?"First sample":"Waiting");
 text("soc-risk-kpi",ok?String(r.score):"—");
 const arc=$("soc-observed-arc");if(arc)arc.setAttribute("stroke-dasharray",(ok?r.score:0)+" 100");
 text("soc-observed-value",ok?String(r.score):"—");
 text("soc-observed-gauge-state",ok?"Observed":"Unavailable");
 text("soc-risk-state",ok?r.score+"/100 · observed":"Unavailable");
 text("soc-risk-note",ok?r.denials_recent_minute_buckets+" recent fixture denials in backend time buckets · sampled at "+new Date(r.observed_at*1000).toLocaleTimeString()+" · not a prediction or production incident count.":"No verified fresh risk snapshot. No synthetic graph points.");
 const f=d?.fixture_receipts,m=d?.pattern_memory;
 const receipts=Number.isFinite(at)&&f?.source==="server_recorded_fixture_denials"&&f.scope==="synthetic_fixture_only"&&f.automatic_containment===false&&Array.isArray(f.events)&&f.events.length<=12;
 const events=receipts?f.events.filter(e=>e?.status===403&&e.decision==="DENY"&&["ARJUNA","KRISHNA","SUDARSHAN"].includes(e.lane)&&Number.isSafeInteger(e.id)):[];
 text("soc-recent-blocks",receipts?String(new Set(events.map(e=>e.id)).size):"—");
 const memory=Number.isFinite(at)&&m?.source==="authenticated_fixture_pattern_memory_v1"&&m.scope==="synthetic_fixture_only"&&m.model_retrained===false&&m.automatic_containment===false&&Number.isSafeInteger(m.patterns_saved)&&Number.isSafeInteger(m.candidate_revisions)&&Array.isArray(m.profiles)&&m.patterns_saved===m.profiles.length;
 text("soc-test-patterns",memory?String(m.patterns_saved):"—");
 text("soc-anomaly-patterns",memory?String(m.profiles.filter(p=>p.lane==="KRISHNA").length):"—");
 text("soc-test-revisions",memory?String(m.candidate_revisions):"—");
}

function socRender(d,latency){
 socObserved(d);
 if(!$("soc-health"))return;
 const ok=Number.isFinite(d?.server_epoch_seconds),a=d?.site_activity,f=d?.fixture_receipts,p=d?.packet_runtime,m=d?.pattern_memory;
 text("soc-feed-health",ok?"Snapshot received":"Feed unavailable");
 text("soc-last-sync",ok?new Date(d.server_epoch_seconds*1000).toLocaleTimeString():"—");
 text("soc-latency",ok&&Number.isFinite(latency)?Math.round(latency)+" ms":"—");
 text("soc-sensor",ok&&["absent","capturing","processing","stale"].includes(d.sensor_status?.state)?d.sensor_status.state:"Unknown");
 text("soc-engine-garuda",p?.status==="ready"?"Checkpoint reported ready":p?.status==="busy"?"Inference busy":"Readiness unverified");
 const traffic=ok&&a?.source==="first_party_page_requests"&&a.is_model_input===false&&Number.isSafeInteger(a.requests_5m)&&a.requests_5m>=0;
 if(traffic){
  const at=d.server_epoch_seconds;
  if(socSamples.at(-1)?.at!==at)socSamples.push({at,value:a.requests_5m});
  socSamples=socSamples.filter(x=>x.at<=at&&x.at>=at-180).slice(-12);
 }else socSamples=[];
 socBars("soc-traffic-bars",socSamples.map(x=>({value:x.value,label:new Date(x.at*1000).toLocaleTimeString(),short:new Date(x.at*1000).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false})})),["#4ddcff","#83aaff","#ad93ff"]);
 text("soc-traffic-state",traffic?"Observed samples":"Unavailable");
 text("soc-traffic-note",traffic?socSamples.length+" sampled rolling five-minute windows · last 3 minutes of this session · windows overlap. Not attacks.":"No verified request samples; chart withheld.");
 const receipts=ok&&f?.source==="server_recorded_fixture_denials"&&f.scope==="synthetic_fixture_only"&&Array.isArray(f.events)&&f.events.length<=12;
 const lanes=["ARJUNA","KRISHNA","SUDARSHAN"];
 const valid=receipts?f.events.filter(e=>e?.decision==="DENY"&&e.status===403&&lanes.includes(e.lane)):[];
 socBars("soc-lane-bars",receipts?lanes.map(l=>({value:valid.filter(e=>e.lane===l).length,label:l+" test-route denials",short:l})):[],["#4ddcff","#ad93ff","#f2bd88"]);
 text("soc-lane-state",receipts?"Recorded receipts":"Unavailable");
 text("soc-lane-note",receipts?valid.length+" denials in the bounded recent receipt list · not lifetime totals or production incidents.":"Receipt source unavailable.");
 text("soc-engine-arjuna",receipts?"Test receipt feed available":"Receipt source unavailable");
 text("soc-engine-krishna",m?.source==="authenticated_fixture_pattern_memory_v1"?"Test review memory available":"Review source unverified");
}
function socGauge(active,risk){
 const arc=$("soc-gauge-arc");if(!arc)return;
 const valid=active&&Number.isFinite(risk)&&risk>=0&&risk<=100;
 arc.setAttribute("stroke-dasharray",(valid?risk:0)+" 100");
 text("soc-gauge-value",valid?risk.toFixed(1):"—");text("soc-gauge-state",valid?"Advisory":"Awaiting capture");
 text("soc-gauge-note",valid?"Peak remaining supported advisory horizon · not confirmed compromise or execution.":"No supported fresh forecast. Historical replay is separate.");
}
function refreshHostedForecast(){
 if(!IS_HOSTED_RELAY||!globalThis.KrishnaForecastView)return;
 const now=hostedClock===null?NaN:hostedClock+(performance.now()-hostedClockAt)/1000;
 const feed=hostedFeed?{...hostedFeed,sensor_status:{...hostedFeed.sensor_status,sensor_age_seconds:Number.isFinite(hostedFeed.sensor_status?.sensor_age_seconds)?hostedFeed.sensor_status.sensor_age_seconds+(performance.now()-hostedClockAt)/1000:null}}:null;
 const view=globalThis.KrishnaForecastView.classify(hostedForecastEvent,feed,now);
 const event=hostedForecastEvent,root=$('prediction'),metric=$('score')?.closest('article');
 const runtime=feed?.packet_runtime,heartbeat=feed?.sensor_status;
 const sensorLive=['capturing','processing'].includes(heartbeat?.state)&&Number.isFinite(heartbeat.sensor_age_seconds)&&heartbeat.sensor_age_seconds>=0&&heartbeat.sensor_age_seconds<90;
 text('packet-model-ready',runtime?.status==='ready'?'Checkpoint loaded':runtime?.status==='busy'?'Inference busy':'Not verified');
 text('packet-source-ready',sensorLive?'Authenticated · '+heartbeat.state:heartbeat?.state==='stale'?'Stale heartbeat':'Awaiting authorized source');
 text('packet-support-ready',runtime?.support_gate_configured===true?'Validation gate configured':runtime?.support_gate_configured===false?'Not fitted':'Unknown');
 text('packet-history-ready',Number.isFinite(runtime?.history_seconds)?runtime.history_seconds+'s closed history':'—');
 const blockers=[];
 if(!sensorLive)blockers.push('No fresh authorized packet source');
 if(runtime?.support_gate_configured===false)blockers.push('Cloud checkpoint lacks fitted support gate');
 if(runtime?.status!=='ready')blockers.push('Cloud readiness not verified');
 const archived=event&&Number.isFinite(event.cutoff_epoch_seconds)&&Array.isArray(event.trajectory)&&now>=event.cutoff_epoch_seconds+event.trajectory.at(-1)?.horizon_seconds;
 const status=view.active?'ACTIVE ADVISORY':!feed?.online?'OFFLINE':!sensorLive?'AWAITING FRESH PACKETS':archived?'EXPIRED':view.state;
 if(root)root.dataset.forecastState=view.state;
 const packetDetails=$('soc-packet-details');
 if(packetDetails&&view.active&&packetDetails.dataset.wasActive!=='yes')packetDetails.open=true;
 if(packetDetails)packetDetails.dataset.wasActive=view.active?'yes':'no';
 text('soc-packet-summary',view.active?'Supported advisory · active':status+' · unavailable');

 if(metric)metric.classList.toggle('forecast-stale',!view.active);
 text('forecast-status',view.active?'ACTIVE ADVISORY':status+' · NO LIVE PREDICTION');
 text('forecast-unavailable',view.active?'':(blockers.length?blockers.join(' · '):view.reason)+'. Packet prediction withheld; HTTP forecast remains independent.');
 text('forecast-cutoff',event&&Number.isFinite(event.cutoff_epoch_seconds)?'Capture: '+new Date(event.cutoff_epoch_seconds*1000).toLocaleString():'');
 text('forecast-expiry',view.active?'Expires in '+Math.max(0,Math.ceil(view.expiresAt-now))+'s':'');
 const label=metric?.querySelector('label'),hint=metric?.querySelector('small');
 if(label)label.textContent=view.active?'PACKET AI ADVISORY SCORE':'PACKET AI FORECAST SCORE';
 if(hint)hint.textContent=view.active?view.reason:status+' · no live packet score';
 const chart=$('traj-svg');
 if(view.active){
   const risk=Math.max(...view.remaining.map(p=>p.malicious_flow_probability))*100;
   setLiveScore(risk);
   socGauge(true,risk);
   text('live-state','SUPPORTED · ADVISORY ONLY');
 }else{
   text('score','—');text('chart-score','—');socGauge(false);
   text('live-state',status+' · NOT LIVE');
 }
 if(event&&Array.isArray(event.trajectory)){
   const values=event.trajectory.map(p=>p.malicious_flow_probability*100);
   drawPoints(view.active?values:[]);
   text('future','ARCHIVED MODEL OUTPUT · '+(event.supported?'support flag reported':'input support unverified')+' · '+event.trajectory.map(p=>'+'+p.horizon_seconds+'s '+(p.malicious_flow_probability*100).toFixed(1)+'%').join(' · '));
   text('packet-horizons',view.active?view.remaining.map(p=>'+'+p.horizon_seconds+'s: '+(p.malicious_flow_probability*100).toFixed(1)+'%').join(' · '):'');
 }else{
   drawPoints([]);text('future','No archived model result.');text('packet-horizons','');
 }
 if(chart)chart.setAttribute('aria-label',view.active?'Supported advisory model forecast horizons':'No active forecast; archived model values are textual only');
}
async function pollLive(){
 if(livePollBusy||document.hidden)return;
 livePollBusy=true;
 try{
  const socStarted=performance.now();
  const d=await api('/bridge/live/events?after='+liveCursor);
  if(IS_HOSTED_RELAY){
   if(!Number.isSafeInteger(d.cursor)||d.cursor<0||!Number.isFinite(d.server_epoch_seconds))throw Error('Invalid cloud forecast clock or cursor');
   if(d.cursor<liveCursor){liveCursor=0;hostedForecastEvent=null;lastSensorForecast=null;}
   hostedClock=d.server_epoch_seconds;hostedClockAt=performance.now();
   hostedFeed={online:true,state:d.state,gap:d.gap,sensor_status:d.sensor_status,packet_runtime:d.packet_runtime};
   if(REAL_EVIDENCE_ONLY){renderActualTraffic(d.site_activity,d.server_epoch_seconds);renderActualPageForecast(d.http_forecast);}
   else{renderObservedRisk(d.fixture_risk);renderHttpForecast(d.http_forecast);}
   renderPacketReplay(d.packet_replay);
   renderDefenceReceipts(d.fixture_receipts,d.fixture_risk,d.http_forecast);
   renderPatternMemory(d.pattern_memory);
   socRender(d,performance.now()-socStarted);
   const heartbeat=d.sensor_status||{};
   document.dispatchEvent(new CustomEvent('krishna:sensor-status',{detail:{
     backend:'online',
     sensor:['absent','capturing','processing','stale'].includes(heartbeat.state)?
       heartbeat.state:'absent',
     captureSeconds:Number.isSafeInteger(heartbeat.capture_seconds)?
       heartbeat.capture_seconds:null,
     sensorAge:Number.isFinite(heartbeat.sensor_age_seconds)?
       heartbeat.sensor_age_seconds:null,
     forecast:['waiting','near_live','stale','disabled'].includes(d.state)?
       d.state:'waiting',
     forecastAge:Number.isFinite(d.sensor_age_seconds)?d.sensor_age_seconds:null
   }}));
  }
  if(d.site_activity && d.site_activity.is_model_input===false){
   document.dispatchEvent(new CustomEvent('krishna:site-activity',{detail:d.site_activity}));
  }
  if(d.gap)feed('Sensor event gap','Older samples expired from bounded in-memory event feed');
  for(const event of d.events||[]){
   if(event.id<=liveCursor)continue;
   liveCursor=event.id;
   if(event.kind!=='forecast')continue;
   if(IS_HOSTED_RELAY)hostedForecastEvent=event;
   else render({trajectory:event.trajectory},'sensor');
   lastSensorForecast={score:event.score,supported:event.supported===true,
     cutoffEpoch:event.cutoff_epoch_seconds,id:event.id};
   if(IS_HOSTED_RELAY){
     document.dispatchEvent(new CustomEvent('krishna:forecast-received',{detail:{
       id:event.id,score:event.score,supported:event.supported===true,
       alert:event.alert===true,cutoffEpoch:event.cutoff_epoch_seconds
     }}));
   }
   if(!REAL_EVIDENCE_ONLY&&event.alert&&(!IS_HOSTED_RELAY||globalThis.KrishnaForecastView?.classify(event,hostedFeed,hostedClock).active)){threats+=1;animateMetric('threats',threats);}
   const scope=event.supported?'Support flag reported':'UNVERIFIED INPUT SUPPORT';
   feed('Sensor capture · '+event.score.toFixed(1)+'%','Advisory shadow forecast · '+scope+' · No automatic action');
   if(!rows++)$('events').replaceChildren();
   const tr=document.createElement('tr');
   for(const value of [new Date(event.cutoff_epoch_seconds*1000).toLocaleTimeString()+' / SENSOR',
      event.score.toFixed(1)+'%','GARUDA · SHADOW',
      'Completed PCAP/CSV capture · '+scope+' · NO CONTAINMENT']){
     const td=document.createElement('td');td.textContent=value;tr.append(td);
   }
   $('events').prepend(tr);while($('events').children.length>100)$('events').lastChild.remove();
  }
  if(IS_HOSTED_RELAY){
    const metric=$('score')?.closest('article');
    const metricLabel=metric?.querySelector('label');
    const metricHint=metric?.querySelector('small');
    if(metricLabel)metricLabel.textContent=lastSensorForecast?
      'LAST MODEL ESTIMATE':'FORECAST · AWAITING CAPTURE';
    if(metricHint)metricHint.textContent=!lastSensorForecast?
      'No forecast received; sensor heartbeat is separate':
      (lastSensorForecast.supported?'Input support reported':'INPUT SUPPORT UNVERIFIED')+
      (d.state==='stale'?' · HISTORICAL / STALE':
        d.state==='near_live'?' · recent capture':' · not live');
    if(metric)metric.classList.toggle('forecast-stale',
      Boolean(lastSensorForecast)&&d.state!=='near_live');
    const chart=$('traj-svg');
    if(chart)chart.setAttribute('aria-label',lastSensorForecast?
      'Four genuine future risk horizon estimates from the last completed PCAP; '+
        (d.state==='stale'?'stale; ':'')+
        (lastSensorForecast.supported?'input support reported':'input support unverified'):
      'Waiting for real model forecast; no fabricated graph points');
    const observed=$('threats')?.closest('article')?.querySelector('small');
    if(observed)observed.textContent='Advisory flags · not confirmed attacks';
  }
  const states={
    disabled:['Sensor not configured','DISABLED · NO LIVE DATA'],
    waiting:['Waiting for completed capture','WAITING FOR SENSOR'],
    stale:['Sensor data stale','STALE · LAST CAPTURE'],
    near_live:['Near-live sensor connected','NEAR-LIVE · SHADOW ONLY'],
  };
  const pair=states[d.state]||states.waiting;
  if(IS_HOSTED_RELAY){
   const heartbeat=d.sensor_status||{},present=heartbeat.state==='capturing'||heartbeat.state==='processing';
   const cloudState=d.state==='near_live'?'Backend linked · real capture received':
     present?'Backend linked · sensor '+heartbeat.state:
     d.state==='stale'?'Backend linked · forecast stale':'Backend linked · waiting for sensor';
   text('connection',cloudState);
   text('mode',d.state==='near_live'?'RENDER CONNECTED · SHADOW AI':
     present?'RENDER CONNECTED · SENSOR '+heartbeat.state.toUpperCase():
     'RENDER CONNECTED · SENSOR WAITING');
   text('proof-runtime',present?'Render online · packet sensor '+heartbeat.state:
     'Render telemetry connected · PostgreSQL available');
   text('runtime-detail',present?
     'Authorized packet sensor last heartbeat '+heartbeat.sensor_age_seconds+'s ago; '+heartbeat.capture_seconds+'s capture batches. Garuda forecasts appear only after a completed compatible capture.':
     'Cloud relay is online. Garuda inference requires a separate authorized packet sensor; recorded replay is not live.');
   text('proof-posture','SHADOW ONLY · NO AUTO BLOCK');
   const proof=$('proof-runtime');
   if(proof){proof.classList.add('runtime-ok');proof.classList.remove('runtime-warn');}
  }else{
   text('connection',pair[0]);
   text('mode',pair[1]);
  }
  text('live-sensor-message',
       d.state==='near_live'?'Last authenticated capture received '+d.sensor_age_seconds+'s ago. Advisory only; no automatic containment.':
       d.state==='stale'?'No recent sensor capture. Last update '+d.sensor_age_seconds+'s ago; existing score is historical.':
       d.state==='disabled'?'Set GARUDA_LIVE_SENSOR_TOKEN and start the local live_publisher. Auto-replay is disabled.':
       IS_HOSTED_RELAY&&['capturing','processing'].includes(d.sensor_status?.state)?
       'Private sensor is '+d.sensor_status.state+' real packets ('+d.sensor_status.capture_seconds+'s batches). No model output has been fabricated.':
       'No real captures received yet. Auto-replay is disabled.');
  text('live-state',
    d.state==='near_live'?'NEW CLOSED-CAPTURE MODEL FORECAST · ADVISORY':
    d.state==='stale'?'STALE LAST FORECAST · LIVE SENSOR STATUS SEPARATE':
    IS_HOSTED_RELAY&&['capturing','processing'].includes(d.sensor_status?.state)?
    'Real packet sensor '+d.sensor_status.state+' · awaiting forecast':pair[1]);
  if(IS_HOSTED_RELAY)refreshHostedForecast();
 }catch(e){
  if(IS_HOSTED_RELAY){
   document.dispatchEvent(new CustomEvent('krishna:sensor-status',{detail:{backend:'offline',sensor:'unavailable',forecast:'unavailable'}}));
  }
  text('connection',IS_HOSTED_RELAY?'Render telemetry unavailable':'Sensor feed offline');
  text('mode','OFFLINE · NO LIVE DATA');
  if(IS_HOSTED_RELAY){
   text('proof-runtime','Render telemetry unavailable');
   text('runtime-detail','Cloud API health check failed. Historical model evidence is separate; live model output is not confirmed.');
   const proof=$('proof-runtime');
   if(proof){proof.classList.remove('runtime-ok');proof.classList.add('runtime-warn');}
  }
  if(IS_HOSTED_RELAY&&lastSensorForecast){
    const metric=$('score')?.closest('article');
    if(metric)metric.classList.add('forecast-stale');
    const hint=metric?.querySelector('small');
    if(hint)hint.textContent='Cloud feed offline · last score historical';
  }
  text('live-sensor-message','Live endpoint unavailable: '+e.message);
  if(IS_HOSTED_RELAY){hostedFeed=null;refreshHostedForecast();if(REAL_EVIDENCE_ONLY){renderActualTraffic(null);renderActualPageForecast(null);}else{renderObservedRisk(null);renderHttpForecast(null);}renderPacketReplay(null);renderDefenceReceipts(null,null,null);renderPatternMemory(null);socRender(null);}
 }finally{livePollBusy=false;if(fixtureRefreshQueued){fixtureRefreshQueued=false;queueMicrotask(pollLive);}}
}

function addSensorPanel(){
 const root=document.createElement('section');root.id='live-telemetry';root.className='panel';
 root.innerHTML='<div class="panel-head"><div><span class="eyebrow">NEAR-LIVE TELEMETRY · SHADOW ONLY</span><h2>Real capture sensor status</h2></div><button type="button" id="manual-replay" class="primary">Recorded demo (manual)</button></div><p class="muted" id="live-sensor-message">Checking local sensor feed… No data is simulated.</p><p class="muted">A completed capture must contain genuine recent timestamps. Forecasts are advisory and cannot authorize Arjuna, Krishna or Sudarshana containment.</p>';
 const metrics=document.querySelector('.metrics');
 if(metrics)metrics.after(root);
 else document.querySelector('main')?.prepend(root);
 const demo=$('manual-replay');if(demo)demo.onclick=replay;
 const alertLabel=$('threats')?.closest('article')?.querySelector('label');
 if(alertLabel)alertLabel.textContent=IS_HOSTED_RELAY?
   'ADVISORY MODEL FLAGS':'MODEL ALERTS · LAB + SENSOR';
}

for(const [key,name,desc] of scenarios){
 const b=document.createElement('button');b.className='attack';
 const tag=document.createElement('span'),title=document.createElement('b'),sub=document.createElement('small');
 tag.textContent='NETWORK LAB ↗';title.textContent=name;sub.textContent=desc;b.append(tag,title,sub);b.onclick=()=>run(key);$('attacks').append(b);
}
$('campaign').onclick=async()=>{for(const [key] of scenarios)await run(key)};

async function counters(){
 try{
  const r=await api('/bridge/response');
  animateMetric('patterns',r.memory_count??'—');
  animateMetric('mutations',r.validated_mutation_count??'N/A');
 }catch(e){text('patterns','—');text('mutations','—')}
}

async function proofStatus(){
 try{
  const s=await api('/bridge/status'),latest=s.latest_state_runtime||{},arch=s.runtime_architecture||{};
  const history=(Number(latest.history_windows)||8)*(Number(latest.window_seconds)||10),horizon=(Number(latest.forecast_windows)||4)*(Number(latest.window_seconds)||10);
  const live=latest.enabled===true&&Number(latest.feature_count)===34&&latest.packet_features_trained===true&&latest.risk_head_trained===false&&latest.stage_head_trained===false;
  text('proof-runtime',live?'V123 state runtime live':'Runtime connected · state path review');
  $('proof-runtime').classList.toggle('runtime-ok',live);$('proof-runtime').classList.toggle('runtime-warn',!live);
  text('proof-contract',(latest.feature_count||34)+' features · '+history+'s → '+horizon+'s');
  text('runtime-detail',live?(latest.fresh_external_evidence||'V123 PASS')+' · packet-trained · state-only runtime':'Runtime connected; latest state contract is not fully verified.');
  const separated=arch.outputs_are_not_conflated===true;
  text('runtime-separation',separated?'Dual-runtime outputs verified separate':'Risk/state output separation under review');
  text('proof-posture',s.enforcement_enabled?'Enforcement armed':'Review gated');
 }catch(e){
  text('proof-runtime','Runtime proof unavailable');$('proof-runtime').classList.remove('runtime-ok');$('proof-runtime').classList.add('runtime-warn');
  text('runtime-detail','Live status unavailable; frozen V128 CI evidence remains separate.');
 }
}

$('analyze-file').onclick=async()=>{
 const file=$('capture-file').files[0];
 if(!file||file.size>72*1024*1024){text('upload-status','Select a CSV or PCAP of at most 72 MiB.');return;}
 if(busy){text('upload-status','Wait for the active forecast to finish.');return;}
 let kind=file.name.split('.').pop().toLowerCase();
 if($('upload-model').value==='v48')kind='v48csv';
 busy=true;locked(true);$('analyze-file').disabled=true;text('upload-status','Analyzing local telemetry…');
 try{
  const r=await fetch('/bridge/analyze?kind='+encodeURIComponent(kind),{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:file});
  const d=await r.json();if(!r.ok)throw Error(d.error||'Upload failed');
  if(d.lane==='v48_joint_shadow'){text('upload-status',d.status+' · shadow only · evidence scores, not probabilities');text('upload-result',JSON.stringify(d,null,2));return;}
  renderLatestState(d.latest_state_forecast);
  text('upload-status',d.status+' · '+d.windows+' windows · '+d.forecasts.length+' forecasts');
  text('upload-result',JSON.stringify({input_sha256:d.input_sha256,model_sha256:d.model_sha256,scope:d.scope,withheld:d.withheld,forecasts:d.forecasts.map(f=>({cutoff:f.cutoff_epoch_seconds,trajectory:f.trajectory.map(p=>({horizon_seconds:p.horizon_seconds,risk:p.malicious_flow_probability})),stage:f.predicted_attack_stage||'Insufficient evidence',features:f.explanation.feature_attributions.slice(0,5),nodes:f.explanation.node_importance}))},null,2));
  for(const f of d.forecasts)render(f);
  if(d.forecasts.length)feed('Uploaded file analyzed',d.forecasts.length+' model outputs; no containment issued');
 }catch(e){text('upload-status',e.message)}
 finally{busy=false;locked(false);$('analyze-file').disabled=false}
};

function renderLatestState(state){
 if(!state)return;
 text('latest-state-status',state.status+' · state-only model; risk and future-stage heads are not promoted');
 const horizons=state.trajectory||[];
 const feature=(state.feature_names||[]).indexOf('bytes_log');
 const svg=$('latest-state-line');
 if(svg)svg.setAttribute('d',horizons.map((p,i)=>{const value=Number(p.state_vector[feature]);return (i?'L':'M')+(40+i*240)+','+(210-Math.max(0,Math.min(1,value))*180)}).join(' '));
 text('latest-state-detail',JSON.stringify({model:state.model,model_sha256:state.model_sha256,cutoff:state.cutoff_epoch_seconds,observed:state.ingestion,candidate_decision_forecast:state.candidate_decision_forecast,horizons:horizons.map(p=>({seconds:p.horizon_seconds,bytes_log:p.state_vector[feature]})),reason:state.reason,automatic_containment:state.automatic_containment},null,2));
}

addSensorPanel();
startLiveGraph();
if(IS_HOSTED_RELAY){
 text('patterns','—');
 text('mutations','—');
 text('proof-runtime','Checking Render telemetry relay');
 text('runtime-detail','The cloud relay delivers stored metadata; the trained Garuda model remains on an authorized capture sensor.');
 text('proof-posture','SHADOW ONLY · NO AUTO BLOCK');
}else{
 counters();
 proofStatus();
 setInterval(counters,5000);
 setInterval(proofStatus,10000);
}
if(IS_HOSTED_RELAY&&$('soc-risk-line'))document.addEventListener('krishna:fixture-recorded',()=>{if(livePollBusy)fixtureRefreshQueued=true;else void pollLive();});
pollLive();
setInterval(pollLive,SENSOR_POLL_MS);
if(IS_HOSTED_RELAY)setInterval(refreshHostedForecast,1000);
})();
