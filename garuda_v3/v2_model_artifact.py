"""Offline, non-executing model artifact and rollback rehearsal.

Artifacts are JSON numeric state, never executable pickles. Hashes establish
byte integrity, not reviewer identity or source trust. Nothing here writes to
an active runtime, updates policy or authorizes automatic promotion.
"""
import hashlib
import json
import re
import numpy as np

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def make_artifact(coef, intercept, mean, scale, threshold, *, feature_contract, source_hashes):
    arrays=[np.asarray(a,dtype=float) for a in (coef,mean,scale)]
    if (any(a.ndim!=1 or not len(a) or not np.isfinite(a).all() for a in arrays)
        or len({len(a) for a in arrays})!=1 or (arrays[2]<=0).any()
        or not np.isfinite(intercept) or not np.isfinite(threshold)
        or not 0<=threshold<=1):
        raise ValueError("Invalid numeric artifact")
    if not isinstance(feature_contract,str) or not 1<=len(feature_contract)<=200:
        raise ValueError("Explicit feature contract required")
    if (not isinstance(source_hashes,(list,tuple)) or not source_hashes
        or any(not isinstance(s,str) or not re.fullmatch(r"[0-9a-f]{64}",s) for s in source_hashes)
        or len(set(source_hashes))!=len(source_hashes)):
        raise ValueError("Unique reviewed source hashes required")
    payload=dict(schema="krishna-offline-logistic-v1",coef=arrays[0].tolist(),
                 mean=arrays[1].tolist(),scale=arrays[2].tolist(),intercept=float(intercept),
                 threshold=float(threshold),feature_contract=feature_contract,
                 source_hashes=sorted(source_hashes),scope="offline_only")
    return dict(payload=payload,sha256=hashlib.sha256(canonical(payload)).hexdigest())

def verify_artifact(artifact):
    if not isinstance(artifact,dict) or set(artifact)!={"payload","sha256"}:
        raise ValueError("Invalid artifact envelope")
    p=artifact["payload"]
    expected=make_artifact(p["coef"],p["intercept"],p["mean"],p["scale"],p["threshold"],
                           feature_contract=p["feature_contract"],source_hashes=p["source_hashes"])
    if expected!=artifact:
        raise ValueError("Artifact integrity or schema mismatch")
    return p

def scores(artifact, features):
    p=verify_artifact(artifact)
    x=np.asarray(features,dtype=float)
    if x.ndim!=2 or x.shape[1]!=len(p["coef"]) or not np.isfinite(x).all():
        raise ValueError("Feature matrix does not match artifact")
    z=((x-np.asarray(p["mean"]))/np.asarray(p["scale"]))@np.asarray(p["coef"])+p["intercept"]
    if not np.isfinite(z).all():
        raise ValueError("Numerical overflow")
    return np.exp(-np.logaddexp(0,-z))

def rehearse_rollback(incumbent,candidate,features):
    a,b=verify_artifact(incumbent),verify_artifact(candidate)
    if a["feature_contract"]!=b["feature_contract"]:
        raise ValueError("Artifact feature contracts differ")
    before=scores(incumbent,features)
    trial=scores(candidate,features)
    restored=scores(incumbent,features)
    return dict(incumbent_sha256=incumbent["sha256"],candidate_sha256=candidate["sha256"],
                scores_restored=bool(np.array_equal(before,restored)),
                trial_examples=len(trial),scope="in_memory_offline_rehearsal",
                production_rollback_verified=False,promotion_authorized=False)
