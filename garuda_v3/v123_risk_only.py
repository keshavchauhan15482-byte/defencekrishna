"""Offline risk-only candidate on frozen V123. Never promotes or executes policy.

A reviewed raw capture + interval sidecar manifest is mandatory. Unknown history
cannot count as clean and unknown future labels remain masked. No stage labels
are needed or fabricated. Evaluation is restricted to clean observed histories.
"""
import argparse
import json
from pathlib import Path
import numpy as np
from .annotations import annotate
from .autograd import Adam
from .coupled_heads import validate_manifest, future_any_target
from .latest_state_runtime import LatestStateForecastService, EXPECTED, _sha256
from .model import GraphWorldModel
from .ps_complete import convert_pcap, FEATURES
from .v101_packet_graph_recovery import HISTORY, HORIZON, MAX_NODES
from .v122_semantic_support_contract import semantic_decisions

ROOT = Path(__file__).resolve().parents[1]
RISK_KEYS = ("risk", "risk_b")
SPLITS = ("train", "validation", "test")
MIN_POS, MIN_NEG = 30, 300

def check_manifest(manifest):
    validate_manifest(manifest)
    base = ROOT / "garuda_v3/artifacts/certification"
    dev = json.loads((base/"v116/summary.json").read_text())["development_sources"]
    consumed = {dev[k]["sha256"] for k in ("phase1","phase2")}
    external = json.loads((base/"v123/one_shot_result.json").read_text())["dataset"]["captures"]
    exposed = consumed | {c["sha256"] for c in external}
    if not consumed.issubset(set(manifest["backbone_development_source_sha256"])):
        raise ValueError("Pinned backbone sources must be declared")
    if exposed & {e["raw_source_sha256"] for e in manifest["test"]}:
        raise ValueError("Previously exposed backbone/state sources cannot be final risk test")
    for split in SPLITS:
        seen = set()
        for e in manifest[split]:
            if e.get("labels_reviewed") is not True or not str(e.get("review_reference","")).strip():
                raise ValueError("Independent annotation review reference required")
            if not all(isinstance(e.get(k),str) and e[k].strip() for k in ("campaign_id","family","raw_source_path","annotation_path")):
                raise ValueError("Capture, campaign, family and annotation required")
            if e["raw_source_sha256"] in seen:
                raise ValueError("Duplicate capture within split")
            seen.add(e["raw_source_sha256"])

def clean_sequences(data):
    x, a, m, y, t = (np.asarray(data[k]) for k in ("x","adj","mask","y","times"))
    n=len(t)
    if x.shape!=(n,MAX_NODES,len(FEATURES)) or a.shape!=(n,MAX_NODES,MAX_NODES) or m.shape!=(n,MAX_NODES):
        raise ValueError("34-feature service graph shape required")
    if t.shape!=(n,) or y.shape!=(n,) or not np.isfinite(t).all() or np.any(t%10) or np.any(np.diff(t)<=0) or not np.isin(y,[-1,0,1]).all():
        raise ValueError("Invalid chronological labels")
    if not all(np.isfinite(v).all() for v in (x,a,m)) or not np.isin(m,[0,1]).all() or np.any((x<0)|(x>1)) or np.any(a<0):
        raise ValueError("Invalid observed graph values")
    out={k:[] for k in ("x","adj","mask","risk_y")}
    # Stride equal to entire history + forecast interval: no overlapping
    # examples inside this capture. Independent campaigns still matter.
    for start in range(0,n-HISTORY-HORIZON+1,HISTORY+HORIZON):
        end=start+HISTORY; stop=end+HORIZON
        if not np.all(np.diff(t[start:stop])==10) or not np.all(y[start:end]==0):
            continue
        if not np.any(y[end:stop]>=0):
            continue
        for k,v in (("x",x),("adj",a),("mask",m)):
            out[k].append(v[start:end])
        out["risk_y"].append(y[end:stop])
    return {k:np.asarray(v) for k,v in out.items()}

def load_capture(entry, base):
    p=(base/entry["raw_source_path"]).resolve()
    annotation=(base/entry["annotation_path"]).resolve()
    if _sha256(p)!=entry["raw_source_sha256"] or _sha256(annotation)!=entry["annotation_sha256"]:
        raise ValueError("Capture/annotation integrity mismatch")
    document=json.loads(annotation.read_text())
    if document.get("campaign_id")!=entry["campaign_id"]:
        raise ValueError("Annotation campaign mismatch")
    data=convert_pcap(p,campaign=entry["campaign_id"],family=entry["family"],mode="service",max_nodes=MAX_NODES)
    if data["metadata"]["source_sha256"]!=entry["raw_source_sha256"]:
        raise ValueError("Capture identity changed")
    return clean_sequences(annotate(data,document))

def load_role(entries, base, runtime):
    parts=[]; families=[]; campaigns=[]; inventory=[]
    for e in entries:
        part=load_capture(e,base)
        count=len(part["risk_y"])
        inventory.append({"campaign":e["campaign_id"],"family":e["family"],"clean_sequences":count})
        if count:
            parts.append(part); families.extend([e["family"]]*count); campaigns.extend([e["campaign_id"]]*count)
    if not parts:
        raise ValueError("No nonoverlapping reviewed clean histories in split")
    out={k:np.concatenate([p[k] for p in parts]) for k in parts[0]}
    raw=out["x"]; out["x"],_=runtime._relative_history(raw,out["mask"])
    out["supported"]=semantic_decisions(raw,out["x"],out["mask"])["supported"]
    return out,np.asarray(families),np.asarray(campaigns),inventory

def targets(y):
    return [y[:,h] for h in range(HORIZON)]+[future_any_target(y)]

def scores(p):
    return [p[:,h] for h in range(HORIZON)]+[p.max(1)]

def choose_threshold(y,p,supported):
    if min(int((y==1).sum()),int((y==0).sum()))<5:
        raise ValueError("Validation needs reviewed positive and negative targets")
    if not np.any(supported & (y==1)) or not np.any(supported & (y==0)):
        raise ValueError("Supported validation classes required")
    options=np.unique(np.r_[p[supported],1.000001])
    from .evidence_contracts import binary_metrics as count
    rows=[]
    for threshold in options:
        pred=np.where(supported,(p>=threshold).astype(int),-1)
        row=count(y,pred)
        accepted=count(y[supported],(p[supported]>=threshold).astype(int))
        if row["fpr"]<=.01 and accepted["fpr"]<=.01:
            rows.append((row["recall"],float(threshold)))
    return max(rows)[1]

def assess(y,p,supported,threshold):
    from .evidence_contracts import binary_metrics as count
    all_row=count(y,np.where(supported,(p>=threshold).astype(int),-1))
    accepted=count(y[supported],(p[supported]>=threshold).astype(int))
    # Require recall including abstained positives AND acceptable FPR
    # among actually supported negatives. Abstention cannot hide errors.
    passed=(all_row["positives"]>=MIN_POS and all_row["negatives"]>=MIN_NEG
            and accepted["negatives"]>=MIN_NEG and accepted["positives"]>=MIN_POS
            and all_row["recall"]>=.8 and accepted["fpr"]<=.01
            and all_row["coverage"]>=.8)
    return {"all":all_row,"accepted":accepted,"gate_passed":bool(passed)}

def attach(backbone,seed):
    model=GraphWorldModel(**{**backbone.config,"seed":seed})
    for k,p in model.params.items():
        if k not in RISK_KEYS: p.data=backbone.params[k].data.copy()
        p.requires_grad=k in RISK_KEYS
    return model

def loss(model,d,ids):
    _,_,p=model.forward(d["x"][ids],d["adj"][ids],d["mask"][ids],HORIZON)
    y=d["risk_y"][ids]; known=(y>=0).astype(np.float32)
    p=.000001+.999998*p; target=np.maximum(y,0)
    return -((target*p.log()+(1-target)*(1-p).log())*known).sum()/max(1,known.sum())

def predict(model,d):
    return np.concatenate([model.forward(d["x"][i:i+64],d["adj"][i:i+64],d["mask"][i:i+64],HORIZON)[2].data for i in range(0,len(d["x"]),64)])

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest",type=Path,required=True)
    ap.add_argument("--output",type=Path,required=True)
    ap.add_argument("--epochs",type=int,default=15)
    ap.add_argument("--seeds",type=int,nargs="+",default=[42,43,44])
    args=ap.parse_args()
    if args.output.exists() or args.epochs<1 or len(set(args.seeds))<3 or len(set(args.seeds))!=len(args.seeds):
        ap.error("New output and at least three distinct seeds required")
    manifest=json.loads(args.manifest.read_text());check_manifest(manifest)
    runtime=LatestStateForecastService()
    dev={r:load_role(manifest[r],args.manifest.parent,runtime) for r in SPLITS[:2]}
    train,val=(dev[r][0] for r in SPLITS[:2])
    for d in (train,val):
        for y in targets(d["risk_y"][d["supported"]]):
            if min(int((y==1).sum()),int((y==0).sum()))<5:
                raise ValueError("Insufficient supported clean-history development classes")
    args.output.mkdir(parents=True)
    frozen=[]
    ti=np.flatnonzero(train["supported"]);vi=np.flatnonzero(val["supported"])
    for seed in args.seeds:
        model=attach(runtime.model,seed)
        opt=Adam([model.params[k] for k in RISK_KEYS],lr=.003)
        rng=np.random.default_rng(seed); best=float("inf"); saved=None
        for epoch in range(args.epochs):
            order=rng.permutation(ti)
            for start in range(0,len(order),64):
                loss(model,train,order[start:start+64]).backward();opt.step()
            value=float(loss(model,val,vi).data)
            if value<best: best=value;saved={k:model.params[k].data.copy() for k in RISK_KEYS}
        if saved is None: raise RuntimeError("No finite validation checkpoint")
        for k,v in saved.items():model.params[k].data=v
        for k,p in runtime.model.params.items():
            if k not in RISK_KEYS and not np.array_equal(p.data,model.params[k].data):
                raise RuntimeError("Frozen backbone changed")
        vp=predict(model,val)
        thresholds=[choose_threshold(y,p,val["supported"]) for y,p in zip(targets(val["risk_y"]),scores(vp))]
        path=args.output/f"risk_seed{seed}.npz"
        model.save(path,{"base_model_sha256":EXPECTED["model"],"risk_head_trained":True,"stage_head_trained":False,"risk_output_permitted":False,"shadow_only":True,"clean_history_only":True})
        frozen.append((seed,model,path,thresholds))
    # Persist the selection record before opening final capture bytes.
    freeze={"manifest_sha256":_sha256(args.manifest),"base_model_sha256":EXPECTED["model"],"seeds":[{"seed":seed,"sha256":_sha256(path),"thresholds_validation_only":thresholds} for seed,_,path,thresholds in frozen]}
    (args.output/"selection_freeze.json").write_text(json.dumps(freeze,indent=2,allow_nan=False)+"\n")
    # All seeds, weights and thresholds frozen before final test load.
    test,families,campaigns,inventory=load_role(manifest["test"],args.manifest.parent,runtime)
    reports=[]
    names=["10","20","30","40","any"]
    for seed,model,path,thresholds in frozen:
        p=predict(model,test); rows={}
        for name,y,q,t in zip(names,targets(test["risk_y"]),scores(p),thresholds):
            rows[name]={"overall":assess(y,q,test["supported"],t),"families":{str(f):assess(y[families==f],q[families==f],test["supported"][families==f],t) for f in np.unique(families)}}
        passed=all(c["clean_sequences"]>0 for c in inventory) and all(v["overall"]["gate_passed"] and all(f["gate_passed"] for f in v["families"].values()) for v in rows.values())
        reports.append({"seed":seed,"sha256":_sha256(path),"thresholds_validation_only":dict(zip(names,thresholds)),"metrics":rows,"gate_passed":passed})
    report={"manifest_sha256":_sha256(args.manifest),"base_model_sha256":EXPECTED["model"],"state_backbone_unchanged":True,"inventory":{**{r:dev[r][3] for r in dev},"test":inventory},"seeds":reports,"all_seed_gates_passed":all(r["gate_passed"] for r in reports),"stage_head_trained":False,"automatic_promotion":False,"automatic_containment":False,"claim_boundary":"Nonoverlapping clean-history future-label experiment; annotation references require independent review; not verified compromise warning or live deployment."}
    (args.output/"report.json").write_text(json.dumps(report,indent=2,allow_nan=False)+"\n")
    print(json.dumps(report,indent=2,allow_nan=False))

if __name__=="__main__": main()
