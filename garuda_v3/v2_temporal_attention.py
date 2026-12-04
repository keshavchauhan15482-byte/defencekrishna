"""CPU-only experimental temporal-attention state forecaster.

Uses observed graph features only, with a learned attention pool over history.
Not a full Transformer or a deployed detector. Never authorizes enforcement.
"""
import numpy as np
from .autograd import Tensor, Adam
from .v2_support_aware import fit_support, fit_blend, score_blend

def graph_history(x, adj, mask):
    x,adj,mask=np.asarray(x,float),np.asarray(adj,float),np.asarray(mask)
    if (x.ndim!=4 or x.shape[1]!=8 or not x.shape[2] or not x.shape[3]
        or adj.shape!=x.shape[:3]+(x.shape[2],) or mask.shape!=x.shape[:3]
        or not np.isin(mask,[0,1]).all() or not np.isfinite(x).all()
        or not np.isfinite(adj).all() or (adj<0).any() or not mask.any(axis=2).all()):
        raise ValueError("Require eight fully observed graph windows")
    m=mask.astype(float)
    weights=adj*m[:,:,:,None]*m[:,:,None,:]
    count=m.sum(axis=2,keepdims=True)
    mean=(x*m[...,None]).sum(axis=2)/count
    # Graph context uses directed observed edge weights, never endpoint IDs.
    incoming=weights.sum(axis=-2)
    outgoing=weights.sum(axis=-1)
    def weighted(w):
        return (x*w[...,None]).sum(axis=2)/np.maximum(w.sum(axis=2,keepdims=True),1e-12)
    return np.concatenate([mean,weighted(incoming),weighted(outgoing),np.log1p(count)],axis=-1),mean

class TemporalAttention:
    def __init__(self, features, outputs, seed=42, hidden=16):
        rng=np.random.default_rng(seed)
        self.outputs=outputs
        self.params={}
        def weight(name,a,b):
            self.params[name]=Tensor(rng.normal(0,(2/(a+b))**.5,(a,b)),requires_grad=True)
        for name,a,b in (("embed",features,hidden),("query",hidden,hidden),
                         ("key",hidden,hidden),("value",hidden,hidden),
                         ("ff",hidden,hidden),("out",hidden,4*outputs)):
            weight(name,a,b)
        self.params["position"]=Tensor(rng.normal(0,.02,(8,hidden)),requires_grad=True)
        self.params["bias"]=Tensor(np.zeros(4*outputs),requires_grad=True)
    def forward(self, x, last):
        p=self.params
        h=(Tensor(x)@p["embed"]+p["position"]).tanh()
        query=h[:,-1:,:]@p["query"]
        key=h@p["key"]
        value=h@p["value"]
        logits=(query*key).sum(axis=-1)/(p["query"].data.shape[0]**.5)
        exp=(logits-np.max(logits.data,axis=1,keepdims=True)).exp()
        weights=exp/exp.sum(axis=1,keepdims=True)
        context=(value*weights.reshape(len(x),8,1)).sum(axis=1)
        context=context+(context@p["ff"]).tanh()
        residual=(context@p["out"]+p["bias"]).reshape(len(x),4,self.outputs)
        return residual+last[:,None,:]
    def fit(self, x, last, y, *, epochs=12, seed=42):
        optimizer=Adam(list(self.params.values()),lr=.003)
        rng=np.random.default_rng(seed)
        for _ in range(epochs):
            order=rng.permutation(len(x))
            for start in range(0,len(x),32):
                ids=order[start:start+32]
                loss=(self.forward(x[ids],last[ids])-y[ids]).power(2).mean()
                loss.backward()
                optimizer.step()
        return self

def compare_attention(train, validation, final, *, epochs=12):
    """Each tuple: (observed graph history, adjacency, mask, future state).
    Caller supplies disjoint, predeclared cohorts. Final targets only score.
    """
    if type(epochs) is not int or not 1<=epochs<=100:
        raise ValueError("Bound epochs")
    prepared=[]
    for x,a,m,y in (train,validation,final):
        history,mean=graph_history(x,a,m)
        y=np.asarray(y,float)
        if not len(history) or y.shape!=(len(history),4,mean.shape[-1]) or not np.isfinite(y).all():
            raise ValueError("Aligned fully observed future state required")
        prepared.append((history,mean[:,-1],y))
    tr,va,te=prepared
    if len({a[0].shape[-1] for a in prepared})!=1:
        raise ValueError("Mixed feature contracts")
    center=tr[0].mean(axis=(0,1))
    scale=np.maximum(tr[0].std(axis=(0,1)),1e-5)
    tr,va,te=[((h-center)/scale,last,y) for h,last,y in prepared]
    def mse(p,y): return float(np.mean((p-y)**2))
    support=fit_support(*tr)
    scores=[]
    for seed in (42,43,44):
        model=TemporalAttention(tr[0].shape[-1],tr[2].shape[-1],seed)
        model.fit(*tr,epochs=epochs,seed=seed)
        vp=model.forward(va[0],va[1]).data
        # Freeze selection on validation; do not promote a worse challenger.
        use_attention=mse(vp,va[2])<mse(va[1][:,None,:],va[2])
        fp=model.forward(te[0],te[1]).data
        frozen=fit_blend(support,va[0],va[1],vp,va[2])
        stabilized=score_blend(support,frozen,te[0],te[1],fp,te[2])
        scores.append(dict(seed=seed,stabilized_policy=frozen,stabilized_final=stabilized,
                           validation_attention_mse=mse(vp,va[2]),
                           validation_persistence_mse=mse(va[1][:,None,:],va[2]),
                           final_attention_mse=mse(fp,te[2]),
                           final_persistence_mse=mse(te[1][:,None,:],te[2]),
                           validation_selected="attention" if use_attention else "persistence"))
    # Report research qualification separately from successful execution.
    # Archived phases are not independent release evidence even if every seed improves.
    all_improve=all(s["validation_selected"]=="attention" and
                    s["final_attention_mse"]<s["final_persistence_mse"] for s in scores)
    stabilized_improves=all(s["stabilized_final"]["learned_coverage"]>0 and
                            s["stabilized_final"]["mse"]<s["final_persistence_mse"] for s in scores)
    return dict(seeds=scores,stabilized_archive_gate="PASS" if stabilized_improves else "REJECTED",
                scope="offline state forecasting diagnostic; not attack prediction",
                archived_state_gate="PASS" if all_improve else "REJECTED",
                independent_holdout_certified=False, deployment_authorized=False)
