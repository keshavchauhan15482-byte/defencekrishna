"""Garuda V2 uncertainty and Krishna drift diagnostics.

Offline, non-enforcing. These are descriptive diagnostics, not guarantees under
domain shift. Calibration data must be separate from training and final data.
"""
import math
import numpy as np

def _matrix(values):
    values=np.asarray(values,dtype=float)
    if values.ndim!=2 or not len(values) or not values.shape[1] or not np.isfinite(values).all():
        raise ValueError("Expected finite nonempty [example,feature] matrix")
    return values

def fit_residual_bands(actual, forecast, *, coverage=.90):
    """Finite-sample marginal residual bands for each output dimension.

    Requires exchangeable calibration errors for nominal coverage; correlated
    network observations and shift may violate that assumption.
    """
    actual,forecast=_matrix(actual),_matrix(forecast)
    if actual.shape!=forecast.shape or not 0<coverage<1:
        raise ValueError("Aligned calibration outputs and valid coverage required")
    n=len(actual)
    rank=math.ceil((n+1)*coverage)
    if rank>n:
        raise ValueError("Insufficient calibration examples for coverage")
    residuals=np.abs(actual-forecast)
    radii=np.sort(residuals,axis=0)[rank-1]
    return dict(radii=radii.tolist(),calibration_examples=n,nominal_coverage=coverage,
                coverage_guaranteed=False,scope="marginal calibration residual bands")

def evaluate_bands(actual, forecast, bands):
    actual,forecast=_matrix(actual),_matrix(forecast)
    radii=np.asarray(bands["radii"],dtype=float)
    if actual.shape!=forecast.shape or radii.shape!=(actual.shape[1],) or not np.isfinite(radii).all() or (radii<0).any():
        raise ValueError("Band and target dimensions must align")
    hits=np.abs(actual-forecast)<=radii
    return dict(examples=len(actual),empirical_coverage=hits.mean(axis=0).tolist(),
                mean_width=(2*radii).tolist(),joint_coverage=float(hits.all(axis=1).mean()),
                enforcement_authorized=False)

def feature_drift(reference, recent):
    """Two-sample empirical CDF distance per feature; no automatic retraining."""
    reference,recent=_matrix(reference),_matrix(recent)
    if reference.shape[1]!=recent.shape[1] or min(len(reference),len(recent))<30:
        raise ValueError("Aligned features and at least 30 rows in each cohort required")
    distances=[]
    for a,b in zip(reference.T,recent.T):
        a,b=np.sort(a),np.sort(b)
        points=np.union1d(a,b)
        distances.append(float(np.max(np.abs(np.searchsorted(a,points,side="right")/len(a)-
                                             np.searchsorted(b,points,side="right")/len(b)))))
    return dict(reference_examples=len(reference),recent_examples=len(recent),
                feature_cdf_distance=distances,largest_distance=max(distances),
                model_update_authorized=False,scope="descriptive feature shift; no significance or threat classification claim")
