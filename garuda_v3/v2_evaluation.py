"""Offline V2 evaluation tools. No network IO, enforcement or model promotion."""
from __future__ import annotations
import numpy as np

HORIZONS = (10, 20, 30, 40)

def compare_rollouts(actual, learned, persistence, observed, campaigns):
    """Same observed targets for every model; equal campaign weighting."""
    y, p, b = [np.asarray(a, dtype=float) for a in (actual, learned, persistence)]
    m = np.asarray(observed)
    g = np.asarray(campaigns)
    if (y.ndim != 3 or y.shape[1] != 4 or p.shape != y.shape or
        b.shape != y.shape or m.shape != y.shape or m.dtype != bool or
        g.shape != (len(y),) or g.dtype.kind not in "US" or
        not len(y) or not all(str(v).strip() for v in g)):
        raise ValueError("Expected [example,4,feature] with aligned boolean mask and campaign IDs")
    if not all(np.isfinite(a[m]).all() for a in (y,p,b)):
        raise ValueError("Non-finite observed values")
    results = []
    for i, seconds in enumerate(HORIZONS):
        paired = []
        for campaign in np.unique(g):
            keep = m[:,i] & (g == campaign)[:,None]
            if keep.any():
                target = y[:,i][keep]
                paired.append((float(np.mean((p[:,i][keep]-target)**2)),
                               float(np.mean((b[:,i][keep]-target)**2))))
        if not paired:
            results.append(dict(seconds=seconds, campaigns=0, model_mse=None,
                                persistence_mse=None, relative_improvement=None))
            continue
        model, base = np.mean(paired, axis=0)
        results.append(dict(seconds=seconds, campaigns=len(paired),
                            model_mse=float(model), persistence_mse=float(base),
                            relative_improvement=float(1-model/base) if base > 0 else None))
    return dict(horizons=results, scope="descriptive matched campaign-macro rollout evaluation",
                forecast_risk_increment_certified=False, deployment_authorized=False)

def _cohort(x, y, groups):
    x, y, groups = np.asarray(x, dtype=float), np.asarray(y), np.asarray(groups)
    if (x.ndim != 2 or not len(x) or not x.shape[1] or y.shape != (len(x),)
        or groups.shape != y.shape or groups.dtype.kind not in "US"
        or not all(str(v).strip() for v in groups) or not np.isfinite(x).all()
        or not np.isin(y, [0,1]).all() or len(np.unique(y)) != 2):
        raise ValueError("Require finite features, reviewed binary labels, both classes, campaign IDs")
    return x, y.astype(int), groups

def _metrics(labels, scores, threshold):
    pred = scores >= threshold
    pos, neg = labels == 1, labels == 0
    return dict(recall=float(pred[pos].mean()), fpr=float(pred[neg].mean()),
                positives=int(pos.sum()), negatives=int(neg.sum()))

def evaluate_learning_candidate(train, validation, final, incumbent_validation,
                                incumbent_final, *, incumbent_threshold, max_fpr=.01,
                                feature_contract=None, source_hashes=None):
    """Fit a read-only offline challenger on reviewed labels.
    Final data are evaluation-only; caller must reserve independently sourced
    campaigns before fitting. This does not certify label provenance or novelty.
    """
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    tx, ty, tg = _cohort(*train)
    vx, vy, vg = _cohort(*validation)
    fx, fy, fg = _cohort(*final)
    groups = [set(tg), set(vg), set(fg)]
    if any(groups[i] & groups[j] for i,j in ((0,1),(0,2),(1,2))):
        raise ValueError("Campaign splits overlap")
    if tx.shape[1] != vx.shape[1] or tx.shape[1] != fx.shape[1]:
        raise ValueError("Feature contract mismatch")
    if not 0 < max_fpr <= .01 or not 0 <= incumbent_threshold <= 1:
        raise ValueError("Invalid frozen policy")
    iv, it = map(lambda a: np.asarray(a, dtype=float), (incumbent_validation, incumbent_final))
    if iv.shape != vy.shape or it.shape != fy.shape or any(
        not np.isfinite(a).all() or np.any((a<0)|(a>1)) for a in (iv,it)):
        raise ValueError("Incumbent scores must match cohorts and be probabilities")
    challenger = make_pipeline(StandardScaler(), LogisticRegression(random_state=42, max_iter=1000))
    challenger.fit(tx, ty)
    vs = challenger.predict_proba(vx)[:,1]
    # Conservative empirical threshold selected on validation only.
    negative = np.sort(vs[vy == 0])[::-1]
    allowed = int(np.floor(max_fpr*len(negative)))
    threshold = float(np.nextafter(negative[allowed], np.inf))
    vm = _metrics(vy, vs, threshold)
    imv = _metrics(vy, iv, incumbent_threshold)
    fs = challenger.predict_proba(fx)[:,1]
    fm = _metrics(fy, fs, threshold)
    imf = _metrics(fy, it, incumbent_threshold)
    # No automatic promotion. Small or non-independent cohorts are not evidence.
    adequate = all(int((a == 0).sum()) >= 100 and int((a == 1).sum()) >= 30
                   for a in (vy, fy)) and len(groups[2]) >= 2
    improves = (adequate and vm["fpr"] <= max_fpr and fm["fpr"] <= max_fpr
                and vm["recall"] >= imv["recall"] and fm["recall"] > imf["recall"])
    artifact=None
    if feature_contract is not None or source_hashes is not None:
        from .v2_model_artifact import make_artifact
        scaler, estimator = challenger.steps[0][1], challenger.steps[1][1]
        artifact=make_artifact(estimator.coef_[0], estimator.intercept_[0],
                               scaler.mean_, scaler.scale_, threshold,
                               feature_contract=feature_contract, source_hashes=source_hashes)
    return dict(candidate_artifact=artifact, candidate_threshold=threshold, validation=vm, final=fm,
                incumbent_validation=imv, incumbent_final=imf,
                minimum_sample_gate=bool(adequate),
                candidate_status="REVIEW_CANDIDATE" if improves else "NOT_QUALIFIED",
                promotion_authorized=False,
                scope="offline logistic challenger; reviewed labels and independent provenance required")
