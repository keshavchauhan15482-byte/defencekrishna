"""GeNIS composed-scenario state diagnostic, with within-scenario temporal splits.

The publisher reuses component captures across scenarios. Do not pool them as
independent campaigns. Train each scenario separately, with raw-time embargo.
No label, endpoint or absolute timestamp is a model feature. No risk claims.
"""
import json
import hashlib
import tempfile
import argparse
from pathlib import Path
from zipfile import ZipFile
import numpy as np
import pandas as pd
from sklearn.linear_model import Ridge
from sklearn.preprocessing import StandardScaler
from research_genis_acquire import acquire, verify_archive
from research_genis_state import COLS, FEATURES, make_windows, sequences

NAMES=tuple(f"scenario-{i}-"+("disrupt" if i<=5 else "authtest") for i in range(1,9))
PREFIX="3-scenarios/scenarios-10-sec/"
MD5="7c560f37af540c9e65abae813bdacab4"
SHA256="8a56adc70d4400786b774012c69af1d5264d6733986d5a6d5d500e66b57cf246"

def scenario_clock(series):
    s=series.astype(str).str.strip()
    fields=s.str.extract(r"^(?P<h>[0-9]{1,2}):(?P<m>[0-9]{2}):(?P<s>[0-9]{2}(?:\.[0-9]{1,9})?)$")
    if fields.isna().any().any():
        raise ValueError("Scenario requires HH:MM:SS[.fraction] clock values")
    h,m,sec=(fields[k].astype(float).to_numpy() for k in ("h","m","s"))
    if (h>=24).any() or (m>=60).any() or (sec>=60).any():
        raise ValueError("Invalid time-of-day values")
    return h*3600+m*60+sec


def partitions(times, features):
    # Cut by elapsed time, never reorder or pad absent observations.
    a,b=int(times[0]),int(times[-1])+1
    c1=a+int(.6*(b-a))
    c2=a+int(.8*(b-a))
    masks=(times<c1,(times>=c1+12)&(times<c2),times>=c2+12)
    return [sequences(times[m],features[m]) for m in masks]

def evaluate(parts):
    counts=[len(x) for x,y in parts]
    if counts[0]<30 or min(counts[1:])<10:
        return {"status":"INSUFFICIENT_SEQUENCES","counts":counts}
    (tx,ty),(vx,vy),(fx,fy)=parts
    f=len(FEATURES)
    scaler=StandardScaler().fit(tx.reshape(-1,f))
    def design(x):return scaler.transform(x.reshape(-1,f)).reshape(len(x),-1)
    def mse(x,y,pred):
        return float(np.mean(((pred-y)/scaler.scale_)**2))
    def pred(model,blend,x,y):
        base=np.broadcast_to(x[:,-1:,:],y.shape)
        return base if model is None else base+blend*model.predict(design(x)).reshape(y.shape)
    baseline_val=mse(vx,vy,pred(None,0,vx,vy))
    best=(baseline_val,0.,0.)
    chosen=None
    residual=(ty-tx[:,-1:,:]).reshape(len(tx),-1)
    for penalty in (1.,10.,100.):
        model=Ridge(alpha=penalty).fit(design(tx),residual)
        for blend in (.125,.25,.5,1.):
            key=(mse(vx,vy,pred(model,blend,vx,vy)),blend,penalty)
            if key<best:best,chosen=key,model
    final=pred(chosen,best[1],fx,fy)
    base=pred(None,0,fx,fy)
    err=((final-fy)/scaler.scale_)**2
    base_err=((base-fy)/scaler.scale_)**2
    return dict(status="EVALUATED",counts=counts,selected_blend=best[1],ridge_penalty=best[2],
        validation_mse=best[0],validation_persistence_mse=baseline_val,
        final_mse=float(err.mean()),final_persistence_mse=float(base_err.mean()),
        horizon_mse=err.mean(axis=(0,2)).tolist(),horizon_persistence_mse=base_err.mean(axis=(0,2)).tolist(),
        state_gate="PASS" if best[1]>0 and err.mean()<base_err.mean() else "REJECTED")

def run(path):
    digest=hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):digest.update(chunk)
    if digest.hexdigest()!=SHA256:raise ValueError("Frozen scenario SHA256 mismatch")
    reports={}
    with ZipFile(path) as z:
        for name in NAMES:
            member=PREFIX+name+".csv"
            info=z.getinfo(member)
            if info.file_size>768*1024*1024:raise ValueError("Bounded member required")
            with z.open(info) as f:
                frame=pd.read_csv(f,usecols=COLS,dtype=str,keep_default_na=False)
            clock=scenario_clock(frame["StartTime"])
            # A large backward jump may indicate a day rollover or unsorted input.
            # Neither may be silently interpreted as a same-day sequence.
            if (np.diff(clock)<-3600).any():raise ValueError("Ambiguous scenario clock rollover/order")
            times,features=make_windows(frame,parse_time=scenario_clock)
            reports[name]={"rows":len(frame),"windows":len(times),
                "result":evaluate(partitions(times,features))}
    scored=[r["result"] for r in reports.values() if r["result"]["status"]=="EVALUATED"]
    return dict(scope="composed-scenario within-scenario temporal state diagnostic; not independent campaigns",
        archive_sha256=SHA256,time_basis="source-local same-day scenario clock; not UTC or receipt time",
        history_seconds=80,horizons_seconds=[10,20,30,40],embargo_seconds=120,scenarios=reports,
        evaluated_scenarios=len(scored),improved_scenarios=sum(r["state_gate"]=="PASS" for r in scored),
        independent_qualification=False,deployment_authorized=False)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive-dir",type=Path)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--acquire-only",action="store_true")
    mode.add_argument("--evaluate-only",action="store_true")
    args=parser.parse_args()
    if (args.acquire_only or args.evaluate_only) and args.archive_dir is None:
        parser.error("--archive-dir required for split execution")
    def execute(folder):
        path=folder/"3-scenarios.zip"
        if not args.evaluate_only:
            audit=acquire(path.name,MD5,550*1024*1024,folder,expected_sha256=SHA256)
            print(json.dumps({k:v for k,v in audit.items() if k!="csv_schema_samples"},indent=2),flush=True)
        if not args.acquire_only:
            verify_archive(path,MD5,550*1024*1024,SHA256)
            print(json.dumps(run(path),indent=2,allow_nan=False),flush=True)
    if args.archive_dir is not None:
        execute(args.archive_dir)
    else:
        with tempfile.TemporaryDirectory(prefix="genis-scenario-") as tmp:
            execute(Path(tmp))

if __name__=="__main__":main()
