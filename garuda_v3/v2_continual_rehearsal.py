"""Reviewed offline continual-learning rehearsal, not a production trainer.

No unreviewed live payloads are accepted. Callers must independently verify
label/source provenance. Never writes an active model or modifies enforcement.
"""
import hashlib
import numpy as np
from .v2_evaluation import evaluate_learning_candidate
from .v2_model_artifact import verify_artifact, scores, rehearse_rollback

def _cohort(value):
    x,y,g=value
    x=np.asarray(x,dtype=np.float64)
    y,g=np.asarray(y),np.asarray(g)
    if (x.ndim!=2 or not len(x) or not x.shape[1] or not np.isfinite(x).all()
        or y.shape!=(len(x),) or not np.isin(y,[0,1]).all()
        or g.shape!=y.shape or g.dtype.kind not in "US"
        or not all(str(v).strip() for v in g)):
        raise ValueError("Invalid reviewed cohort")
    return x,y.astype(int),g

def _fingerprint(row):
    # Exact numerical duplicate guard; not semantic similarity or source authentication.
    row=np.where(row==0,0,row).astype("<f8")
    return hashlib.sha256(row.tobytes()).hexdigest()

def rehearsal(incumbent, replay, reviewed_new, validation, final, *,
              source_hashes, max_new_fraction=.25):
    old,new,val,test=map(_cohort,(replay,reviewed_new,validation,final))
    if not 0<max_new_fraction<=.25:
        raise ValueError("Bound new-data influence to at most 25% of training rows")
    p=verify_artifact(incumbent)
    if any(c[0].shape[1]!=len(p["coef"]) for c in (old,new,val,test)):
        raise ValueError("Feature dimensions do not match incumbent")
    cohorts=(old,new,val,test)
    groups=[set(c[2]) for c in cohorts]
    if any(groups[i]&groups[j] for i in range(4) for j in range(i+1,4)):
        raise ValueError("Campaign identity overlap")
    seen={}
    for i,(x,y,g) in enumerate(cohorts):
        for row,label in zip(x,y):
            key=_fingerprint(row)
            if key in seen and seen[key]!=(i,int(label)):
                raise ValueError("Conflicting labels or duplicate features across cohorts")
            seen[key]=(i,int(label))
    # Reject repeated vectors inside the new cohort to limit replay amplification.
    if len({_fingerprint(row) for row in new[0]})!=len(new[0]):
        raise ValueError("Repeated feature vectors in new reviewed batch")
    fraction=len(new[0])/(len(old[0])+len(new[0]))
    if fraction>max_new_fraction:
        raise ValueError("Reviewed batch exceeds replay influence budget")
    train=tuple(np.concatenate([old[i],new[i]]) for i in range(3))
    report=evaluate_learning_candidate(train,val,test,
                scores(incumbent,val[0]),scores(incumbent,test[0]),
                incumbent_threshold=p["threshold"],feature_contract=p["feature_contract"],
                source_hashes=source_hashes)
    candidate=report["candidate_artifact"]
    rollback=rehearse_rollback(incumbent,candidate,test[0])
    return dict(evaluation=report,rollback=rollback,
                replay_rows=len(old[0]),reviewed_new_rows=len(new[0]),
                new_fraction=fraction,source_authenticity_verified=False,
                production_learning_enabled=False,promotion_authorized=False)
