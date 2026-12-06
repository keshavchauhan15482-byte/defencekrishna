"""Reproducible, read-only candidate support audit for the deployed PCAP checkpoint.
Never modifies checkpoint weights, metadata, production gate or enforcement.
Reused development holdout is diagnostic, not independent qualification.
"""
from pathlib import Path
import hashlib
import json
import numpy as np
from garuda_v3.data import load_dataset, campaign_examples
from garuda_v3.train import batch, metrics
from garuda_v3.support_gate import fit, score
from garuda_v3.runtime_provenance import split_identities

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def audit(root):
    root=Path(root)
    folder=root/"garuda_v3/artifacts/calibrated_host_v6"
    report=json.loads((folder/"metrics.json").read_text())
    cfg=report["config"]
    for name in ("gnn_lstm.npz","gnn_lstm_test_predictions.npz"):
        if sha(folder/name)!=report["checkpoint_sha256"][name]:
            raise ValueError("Frozen artifact integrity mismatch")
    ds=[load_dataset(root/p) for p in cfg["graphs"]]
    if [d["metadata"]["source_sha256"] for d in ds]!=[d["source_sha256"] for d in report["sources"]]:
        raise ValueError("Training source identity mismatch")
    if any(d["metadata"].get("synthetic") is not False or d["metadata"].get("mode")!="host" or d["metadata"].get("window_seconds")!=60 for d in ds):
        raise ValueError("Expected real compatible packet histories")
    manifest=json.loads((root/cfg["split_manifest"]).read_text())
    if manifest!=report["split_boundaries"]["manifest"]:
        raise ValueError("Split provenance mismatch")
    h,k,stride=(cfg[n] for n in ("history","horizon","stride"))
    splits,_=campaign_examples(ds,manifest,h,k,stride)
    if [len(s) for s in splits]!=[v["examples"] for v in report["split_counts"]]:
        raise ValueError("Frozen split counts mismatch")
    ids=split_identities(ds,splits,h,k)
    train,val,test=[batch(ds,s,h,k) for s in splits]
    gate=fit(train[0],train[2],val[0],val[2])
    accepted=score(gate,test[0],test[2])<=gate["threshold"]
    with np.load(folder/"gnn_lstm_test_predictions.npz",allow_pickle=False) as p:
        probs=np.asarray(p["probabilities"])
    if probs.shape!=test[4].shape or not np.isfinite(probs).all() or np.any((probs<0)|(probs>1)):
        raise ValueError("Frozen prediction alignment invalid")
    y=test[4][:,-1];p=probs[:,-1]
    threshold=report["models"]["gnn_lstm"]["threshold"]
    clean=~test[5].astype(bool)
    return {"protocol":"host_v6_support_candidate_v1",
            "checkpoint_sha256":sha(folder/"gnn_lstm.npz"),
            "split_counts":{n:len(v) for n,v in ids.items()},
            "split_identity_sha256":{n:hashlib.sha256("\n".join(v).encode()).hexdigest() for n,v in ids.items()},
            "fit_sources":{"statistics":"train_only","threshold":"validation_only","excluded":["test","replay"]},
            "validation_coverage":float(np.mean(score(gate,val[0],val[2])<=gate["threshold"])),
            "heldout_development_coverage":float(accepted.mean()),
            "accepted_examples":int(accepted.sum()),"abstained_examples":int((~accepted).sum()),
            "ungated_last_horizon":metrics(y,p,threshold),
            "accepted_last_horizon":metrics(y[accepted],p[accepted],threshold),
            "clean_history_accepted":int((clean&accepted).sum()),
            "clean_history_future_positive_examples":int((clean&(test[4]>0).any(axis=1)).sum()),
            "candidate_gate":gate,
            "evaluation_scope":"reused development holdout; not fresh blind evaluation",
            "promotion_status":"NOT_PROMOTED",
            "automatic_containment":False}
if __name__=="__main__":
    print(json.dumps(audit(Path(__file__).resolve().parents[1]),indent=2,allow_nan=False))
