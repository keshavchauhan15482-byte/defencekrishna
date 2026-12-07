"""Trusted-host Garuda -> Vishnu advisory bridge, no network or execution API.

A separately provisioned collector signs the exact graph-byte digest, capture
digest, tenant and cutoff. The Garuda process derives its own signed advisory
request only after actual inference with a validated runtime support gate.
Collector attestation is not independent physical packet provenance.
"""
import hashlib
import json
import time
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from .inference import ForecastService
from .data import FEATURES
from .vishnu_advisory_admin import AdvisoryAdmin,canonical,digest,finite,fingerprint,SIG

MAX_GRAPH=512*1024
FIELDS={"schema","tenant","source_class","capture_sha256","graph_sha256","cutoff"}
TARGET="malicious flow present in each FUTURE completed-flow window; not compromise probability"

def sha(raw):return hashlib.sha256(raw).hexdigest()

def no_duplicates(pairs):
    d={}
    for k,v in pairs:
        if k in d:raise ValueError("Duplicate JSON key")
        d[k]=v
    return d

class GarudaAdvisoryBridge:
    def __init__(self,checkpoint,admin,tenant,collector_public,producer_private,*,clock=time.time):
        if not isinstance(admin,AdvisoryAdmin) or tenant not in admin.policies:
            raise ValueError("Provisioned advisory policy required")
        if not isinstance(collector_public,Ed25519PublicKey) or not isinstance(producer_private,Ed25519PrivateKey):
            raise ValueError("Separately provisioned collector and producer keys required")
        policy=admin.policies[tenant]
        if fingerprint(producer_private.public_key())!=fingerprint(policy.signer) or fingerprint(collector_public)==fingerprint(policy.signer):
            raise ValueError("Distinct trusted collector and Garuda keys required")
        self.model=ForecastService(Path(checkpoint))
        if (self.model.model_hash not in policy.models or self.model.meta.get("target")!=TARGET or
            policy.target_definition!="malicious_flow" or self.model.meta.get("packet_features_trained") is not True):
            raise ValueError("Model/target outside provisioned policy")
        self.admin=admin;self.tenant=tenant;self.collector=collector_public
        self.producer=producer_private;self.clock=clock
    @staticmethod
    def withheld(reason,**extra):
        return dict(status="WITHHELD",reason=reason,execution_authorized=False,
            containment_authorized=False,production_enforcement_verified=False,**extra)
    def review_graph(self,raw,manifest,signature):
        if not isinstance(raw,bytes) or not 0<len(raw)<=MAX_GRAPH or not isinstance(manifest,dict) or set(manifest)!=FIELDS:
            return self.withheld("INVALID_OBSERVATION")
        try:m=json.loads(canonical(manifest))
        except (TypeError,ValueError,OverflowError,RecursionError):
            return self.withheld("INVALID_OBSERVATION")
        if (m["schema"]!="garuda-collector-attestation-v1" or m["tenant"]!=self.tenant or
            m["source_class"] not in ("live","historical_replay") or not digest(m["capture_sha256"]) or
            m["graph_sha256"]!=sha(raw) or not finite(m["cutoff"]) or m["cutoff"]<=0):
            return self.withheld("INVALID_OBSERVATION")
        if not isinstance(signature,str) or not SIG.fullmatch(signature):
            return self.withheld("INVALID_COLLECTOR_SIGNATURE")
        try:self.collector.verify(bytes.fromhex(signature),canonical(m))
        except InvalidSignature:return self.withheld("INVALID_COLLECTOR_SIGNATURE")
        if m["source_class"]!="live":return self.withheld("HISTORICAL_SOURCE_NOT_LIVE")
        now=self.clock();policy=self.admin.policies[self.tenant]
        if not finite(now) or not 0<=now-m["cutoff"]<=policy.max_age_seconds:
            return self.withheld("STALE_OR_FUTURE_CAPTURE")
        try:
            graph=json.loads(raw,object_pairs_hook=no_duplicates)
            if not isinstance(graph,dict) or set(graph)!={"schema","mode","window_seconds","times","x","adj","mask"}:
                return self.withheld("INVALID_GRAPH_SCHEMA")
            x,_,mask,times=self.model.validate(graph)
            cutoff=float(times[-1]+self.model.meta["window_seconds"])
            if cutoff!=m["cutoff"] or not (x[0,:,:,FEATURES.index("packet_features_present")]*mask[0]).any():
                return self.withheld("CAPTURE_CONTRACT_MISMATCH")
            # Never generate a supported risk request for a legacy model
            # without an integrity-checked validation-fitted support gate.
            if self.model.support_gate is None:
                return self.withheld("MODEL_SUPPORT_GATE_UNAVAILABLE")
            result=self.model.predict(graph,explain=False,allow_unsupported_advisory=True)
            if result["runtime_support"]["supported"] is not True:
                return self.withheld("MODEL_INPUT_UNSUPPORTED")
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
            return self.withheld("INVALID_GRAPH_OR_MODEL_OUTPUT")
        issued=self.clock()
        if not finite(issued) or not now<=issued or issued-cutoff>policy.max_age_seconds:
            return self.withheld("FORECAST_STALE_AFTER_INFERENCE")
        point=next((p for p in result["trajectory"] if cutoff+p["horizon_seconds"]>issued),None)
        if point is None:return self.withheld("FORECAST_HORIZONS_EXPIRED")
        horizon=point["horizon_seconds"]
        prob=point["malicious_flow_probability"]
        if type(horizon) is not int or horizon not in (10,20,30,40,60,120,180,240) or not finite(prob) or not 0<=prob<=1:
            return self.withheld("INVALID_MODEL_OUTPUT")
        # A stable ID prevents a re-signed repeat from creating another
        # record. Different bytes under the same ID fail closed in admin.
        identity=sha(canonical({"tenant":self.tenant,"graph":m["graph_sha256"],"model":self.model.model_hash,"horizon":horizon}))
        request=dict(schema="garuda-advisory-review-v1",tenant=self.tenant,request_id=identity,
            action="review_forecast",source_class="live",input_sha256=m["graph_sha256"],
            model_sha256=self.model.model_hash,cutoff=cutoff,issued_at=issued,
            expires_at=cutoff+horizon,horizon_seconds=horizon,probability=prob,
            supported=True,target_definition=policy.target_definition)
        verdict=self.admin.review(request,self.producer.sign(canonical(request)).hex(),tenant=self.tenant,clock=self.clock)
        return dict(status="ADVISORY_REVIEWED",decision=verdict,collector_signature_verified=True,
            graph_sha256=m["graph_sha256"],capture_authenticity_independently_verified=False,
            execution_authorized=False,containment_authorized=False)

def existing_archive_audit(checkpoint,admin_path):
    """Actual existing checkpoint + historical graph, no current-time relabeling."""
    from deployment.render.packet_replay import run
    from .vishnu_advisory_admin import AdvisoryPolicy
    checkpoint=Path(checkpoint)
    # Ephemeral keys only test transport integrity, not historical capture origin.
    collector=Ed25519PrivateKey.generate();producer=Ed25519PrivateKey.generate()
    model=ForecastService(checkpoint)
    policy=AdvisoryPolicy("archive-audit","v1",producer.public_key(),frozenset({model.model_hash}),"malicious_flow")
    admin=AdvisoryAdmin(admin_path,[policy])
    bridge=GarudaAdvisoryBridge(checkpoint,admin,policy.tenant,collector.public_key(),producer)
    raw=(checkpoint/"replay.json").read_bytes()
    replay=json.loads(raw)
    state=run(model,checkpoint)
    graph={k:replay[k] for k in ("schema","mode","window_seconds","times","x","adj","mask")}
    graph_raw=canonical(graph)
    # No claim to know the original PCAP digest from this replay artifact.
    # Its actual bytes are the historical source being attested in this audit.
    manifest=dict(schema="garuda-collector-attestation-v1",tenant=policy.tenant,
        source_class="historical_replay",capture_sha256=sha(raw),graph_sha256=sha(graph_raw),
        cutoff=state["capture_cutoff"])
    refusal=bridge.review_graph(graph_raw,manifest,collector.sign(canonical(manifest)).hex())
    if refusal["reason"]!="HISTORICAL_SOURCE_NOT_LIVE":raise RuntimeError("Archive boundary failed")
    return dict(scope="existing_historical_graph_actual_state_inference",model_sha256=model.model_hash,
        historical_graph_sha256=sha(raw),support_gate_configured=model.support_gate is not None,
        state=state,admin_result=refusal,live=False,risk_qualified=False,
        capture_authenticity_independently_verified=False,production_authorized=False)
