"""GeNIS 10-second closed-flow state forecasting diagnostic.

The predeclared capture-file split is not a verified independent lineage split.
No endpoint IDs, labels, payloads or filenames enter model inputs. Completed-flow
LastTime is a retrospective availability proxy, not certified collector receipt time.
No attack-risk or pre-compromise claims; no deployment.
"""
import hashlib
import json
from pathlib import Path
import re
import numpy as np
import pandas as pd
from sklearn.linear_model import Ridge
from sklearn.preprocessing import StandardScaler
from zipfile import ZipFile

SHA256="72033b5e3df6e45cda9a339985194d8232c437c243a5037a62ebeff457489b30"
PREFIX="2-flows/flows-10-sec/"
SPLIT={
    "train":("attack-bruteforce-ftp","attack-bruteforce-smb","attack-dos-hulk",
             "attack-dos-pushack","benign-admin-activity"),
    "validation":("attack-bruteforce-ssh","benign-background-activity"),
    "final":("attack-dos-icmp","attack-dos-slowloris","attack-dos-udp","benign-user-activity"),
}
COLS=["StartTime","LastTime","TotPkts","TotBytes","Dur","SrcPkts","DstPkts"]
FEATURES=["log_flow_rows","log_packets","log_bytes","log_mean_duration","source_packet_fraction"]

def timestamp(series):
    s=series.astype(str).str.strip()
    # Explicit date required, or a plausible numeric Unix timestamp in seconds.
    numeric=pd.to_numeric(s,errors="coerce")
    if numeric.notna().all() and numeric.between(946684800,4102444800).all():
        return numeric.to_numpy(dtype=float)
    if not s.str.contains(r"\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b",regex=True).all():
        raise ValueError("Unsupported timestamp format: complete calendar date required")
    t=pd.to_datetime(s,format="mixed",utc=True,errors="raise")
    return t.astype("int64").to_numpy(dtype=float)/1e9

def make_windows(frame, *, parse_time=timestamp):
    if frame.empty: raise ValueError("Empty capture")
    start,end=parse_time(frame["StartTime"]),parse_time(frame["LastTime"])
    if not np.isfinite(start).all() or not np.isfinite(end).all() or (end<start).any():
        raise ValueError("Invalid flow start/end chronology")
    n=frame[COLS[2:]].apply(pd.to_numeric,errors="raise").to_numpy(dtype=float)
    if not np.isfinite(n).all() or (n<0).any(): raise ValueError("Invalid numeric flow totals")
    df=pd.DataFrame({"window":np.floor(end/10).astype(np.int64),
        "packets":n[:,0],"bytes":n[:,1],"duration":n[:,2],"src":n[:,3],"dst":n[:,4]})
    g=df.groupby("window",sort=True).agg(rows=("packets","size"),packets=("packets","sum"),
        bytes=("bytes","sum"),duration=("duration","mean"),src=("src","sum"),dst=("dst","sum"))
    features=np.column_stack([np.log1p(g[c].to_numpy()) for c in ("rows","packets","bytes","duration")]+
        [g["src"].to_numpy()/np.maximum(1,g["src"].to_numpy()+g["dst"].to_numpy())])
    return g.index.to_numpy(),features

def sequences(times,features):
    x,y=[],[]
    for i in range(0,len(times)-11,12):
        if not np.all(np.diff(times[i:i+12])==1):continue
        x.append(features[i:i+8]);y.append(features[i+8:i+12])
    return np.asarray(x,dtype=float).reshape(-1,8,len(FEATURES)),np.asarray(y,dtype=float).reshape(-1,4,len(FEATURES))

def load_archive(path):
    # Acquisition already verified the published MD5; freeze SHA256 from first audit.
    digest=hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):digest.update(chunk)
    if digest.hexdigest()!=SHA256:raise ValueError("Frozen archive SHA256 mismatch")
    cohorts={};audit={}
    with ZipFile(path) as z:
        for split,ids in SPLIT.items():
            for name in ids:
                member=PREFIX+name+".csv"
                info=z.getinfo(member)
                if info.file_size>512*1024*1024:raise ValueError("Member exceeds audit bound")
                with z.open(info) as f:
                    frame=pd.read_csv(f,usecols=COLS,dtype=str,keep_default_na=False)
                times,features=make_windows(frame)
                x,y=sequences(times,features)
                audit[name]={"split":split,"rows":len(frame),"observed_windows":len(times),
                             "nonoverlapping_examples":len(x)}
                if len(x):cohorts[name]=(x,y)
    return cohorts,audit

def evaluate(cohorts):
    if any(not any(n in cohorts for n in names) for names in SPLIT.values()):
        return {"status":"INSUFFICIENT_CONTIGUOUS_HISTORY","deployment_authorized":False}
    tx=np.concatenate([cohorts[n][0] for n in SPLIT["train"] if n in cohorts])
    ty=np.concatenate([cohorts[n][1] for n in SPLIT["train"] if n in cohorts])
    if len(tx)<30:return {"status":"INSUFFICIENT_TRAINING_EXAMPLES","deployment_authorized":False}
    f=len(FEATURES)
    scale=StandardScaler().fit(tx.reshape(-1,f))
    def design(x):return scale.transform(x.reshape(-1,f)).reshape(len(x),-1)
    def metrics(names,model=None,alpha=0):
        reports={}
        for n in names:
            if n not in cohorts:continue
            x,y=cohorts[n]
            last=x[:,-1:, :]
            pred=np.broadcast_to(last,y.shape)
            if model is not None:pred=pred+alpha*model.predict(design(x)).reshape(y.shape)
            # Equal feature normalization derived exclusively from training history.
            err=((pred-y)/scale.scale_)**2
            reports[n]={"examples":len(y),"normalized_mse":float(err.mean()),
                "per_horizon_mse":err.mean(axis=(0,2)).tolist()}
        return {"captures":reports,"macro_normalized_mse":float(np.mean([v["normalized_mse"] for v in reports.values()]))}
    baseval=metrics(SPLIT["validation"])
    best=(baseval["macro_normalized_mse"],0.,0.)
    model=None
    residual=(ty-tx[:,-1:,:]).reshape(len(tx),-1)
    for penalty in (1.,10.,100.):
        candidate=Ridge(alpha=penalty).fit(design(tx),residual)
        for blend in (.125,.25,.5,1.):
            result=metrics(SPLIT["validation"],candidate,blend)
            key=(result["macro_normalized_mse"],blend,penalty)
            if key<best:best=key;model=candidate
    val=metrics(SPLIT["validation"],model,best[1])
    final=metrics(SPLIT["final"],model,best[1])
    baseline=metrics(SPLIT["final"])
    return {"status":"DIAGNOSTIC_COMPLETED","selected_blend":best[1],"ridge_penalty":best[2],
        "validation":val,"validation_persistence":baseval,"final":final,"final_persistence":baseline,
        "state_gate":"PASS" if best[1]>0 and final["macro_normalized_mse"]<baseline["macro_normalized_mse"] else "REJECTED",
        "independent_qualification":False,"deployment_authorized":False}

def run(path):
    cohorts,audit=load_archive(path)
    return {"scope":"retrospective source-native state forecast; not attack risk or live prediction",
        "archive_sha256":SHA256,"features":FEATURES,"history_seconds":80,
        "horizons_seconds":[10,20,30,40],"capture_file_audit":audit,
        "independent_lineage_verified":False,"results":evaluate(cohorts)}
