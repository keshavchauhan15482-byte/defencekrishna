"""Synthetic fixtures test trainer mechanics only, not model quality."""
import numpy as np
import pytest
from garuda_v3.v123_risk_only import (
    clean_sequences, choose_threshold, assess, attach, loss, check_manifest,
)
from garuda_v3.latest_state_runtime import LatestStateForecastService
from garuda_v3.autograd import Adam

def fixture():
    n=48
    x=np.zeros((n,32,34),dtype=np.float32)
    a=np.zeros((n,32,32),dtype=np.float32)
    mask=np.ones((n,32),dtype=np.float32)
    y=np.zeros(n,dtype=np.int8)
    y[8:12]=[0,1,-1,0]
    y[12]=-1
    y[32:36]=[1,0,0,0]
    times=np.arange(n)*10
    times[36:]+=10
    # Unknown history (second sequence); third sequence accepted;
    # fourth sequence has unknown history after label changes below.
    y[36]=1
    return dict(x=x,adj=a,mask=mask,y=y,times=times)

def test_clean_nonoverlap_and_unknown_labels():
    d=clean_sequences(fixture())
    assert len(d["risk_y"])==2
    assert d["risk_y"].tolist()==[[0,1,-1,0],[1,0,0,0]]
    assert d["x"].shape==(2,8,32,34)
    source=fixture();source["times"][5]+=5
    with pytest.raises(ValueError,match="chronological"):
        clean_sequences(source)

def test_supported_false_positive_budget_and_abstentions():
    y=np.r_[np.zeros(400,dtype=int),np.ones(40,dtype=int)]
    p=np.r_[np.full(400,.1),np.full(40,.9)]
    support=np.ones(len(y),dtype=bool)
    t=choose_threshold(y,p,support)
    assert t==.9
    assert assess(y,p,support,t)["gate_passed"]
    support[-20:]=False
    r=assess(y,p,support,t)
    assert r["all"]["recall"]==.5
    assert not r["gate_passed"]
    p[:400]=.95
    assert not assess(y,p,np.ones(len(y),bool),t)["gate_passed"]

def test_actual_backbone_frozen_during_risk_only_gradient():
    runtime=LatestStateForecastService()
    model=attach(runtime.model,42)
    old=model.params["risk_b"].data.copy()
    d=clean_sequences(fixture())
    Adam([model.params["risk"],model.params["risk_b"]]).step()
    loss(model,d,np.arange(2)).backward()
    Adam([model.params["risk"],model.params["risk_b"]]).step()
    assert not np.array_equal(old,model.params["risk_b"].data)
    assert model.stage_count==0
    for k,p in runtime.model.params.items():
        if k not in ("risk","risk_b"):
            assert np.array_equal(p.data,model.params[k].data)

def test_previously_exposed_state_capture_cannot_be_final_risk_test():
    dev=["aaba416bda0cf922e0a2288b5e9cdb3a4050959e14631bc3f1e4d3f1c29395c6","bd24eda4928e3c561756d3cbc5fad4c93554b8c1f2f6e0aba674ff63b4e7bae3"]
    m={k:[{"campaign_id":k,"raw_source_sha256":v}] for k,v in zip(("train","validation","test"),("a"*64,"b"*64,"f0f8f117f7759ca0a1fec5183677fd2e9e52f034d09ab09584bae8172d15b278"))}
    m["backbone_development_source_sha256"]=dev
    with pytest.raises(ValueError,match="Previously exposed"):
        check_manifest(m)
