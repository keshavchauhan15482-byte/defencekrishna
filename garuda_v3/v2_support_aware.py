"""Offline forecast stabilization for development-only archived diagnostics.

Fit input-support bounds and residual caps on training only, select blend on
validation only, and score final archive without changing the frozen rule.
Out-of-support observations use persistence for this *state* experiment, not
a threat probability, live prediction, or automatic defense action.
"""
import numpy as np

def _matrix(x):
    x=np.asarray(x,dtype=float)
    if x.ndim!=3 or not all(x.shape) or not np.isfinite(x).all():
        raise ValueError("Expected finite history or state tensor")
    return x

def fit_support(train_history, train_last, train_target):
    x,y=_matrix(train_history),_matrix(train_target)
    last=np.asarray(train_last,dtype=float)
    if last.shape!=(len(y),y.shape[-1]) or len(x)!=len(y) or not np.isfinite(last).all():
        raise ValueError("Mismatched training tensors")
    # Per-feature robust envelope across observed historical windows.
    flat=x.reshape(-1,x.shape[-1])
    low,high=np.quantile(flat,[.01,.99],axis=0)
    residual_cap=np.quantile(np.abs(y-last[:,None,:]),.95,axis=0)
    return dict(low=low,high=high,residual_cap=residual_cap)

def apply_support(rule, history, last, forecast, *, alpha, max_outside):
    h,f=_matrix(history),_matrix(forecast)
    last=np.asarray(last,dtype=float)
    if (not 0<=alpha<=1 or not 0<=max_outside<=1 or
        last.shape!=(len(f),f.shape[-1]) or len(h)!=len(f) or not np.isfinite(last).all()):
        raise ValueError("Invalid blending inputs")
    lo,hi,cap=rule["low"],rule["high"],rule["residual_cap"]
    if h.shape[-1]!=len(lo) or cap.shape!=f.shape[1:]:
        raise ValueError("Feature contract mismatch")
    outside=((h<lo)|(h>hi)).mean(axis=(1,2))
    use=outside<=max_outside
    base=np.broadcast_to(last[:,None,:],f.shape)
    residual=np.clip(f-base,-cap,cap)
    return base+alpha*use[:,None,None]*residual, use & (alpha>0)

def fit_blend(rule, history, last, forecast, target):
    target=_matrix(target)
    best=None
    for alpha in (0.,.125,.25,.5,1.):
        for cutoff in (.01,.025,.05,.1):
            pred,use=apply_support(rule,history,last,forecast,alpha=alpha,max_outside=cutoff)
            if pred.shape!=target.shape:
                raise ValueError("Target contract mismatch")
            mse=float(np.mean((pred-target)**2))
            # Prefer smaller corrections and stricter support on ties.
            key=(mse,alpha,cutoff)
            if best is None or key<best:
                best=key
    mse,alpha,cutoff=best
    return dict(alpha=alpha,max_outside=cutoff,validation_mse=mse)

def score_blend(rule, policy, history, last, forecast, target):
    target=_matrix(target)
    pred,use=apply_support(rule,history,last,forecast,alpha=policy["alpha"],
                          max_outside=policy["max_outside"])
    if pred.shape!=target.shape:
        raise ValueError("Target contract mismatch")
    return dict(mse=float(np.mean((pred-target)**2)),learned_coverage=float(use.mean()),
                persistence_mse=float(np.mean((last[:,None,:]-target)**2)),
                examples=len(target),deployment_authorized=False)
