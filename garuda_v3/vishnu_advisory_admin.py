"""Independent Vishnu admin: signed Garuda advisory review only.

No LLM, network I/O, firewall changes, containment, command execution or
model promotion. Trusted host provisions tenant-scoped signing keys, model
allowlist and policy version. Signatures establish message origin/integrity,
not physical capture authenticity or calibration quality.
"""
from dataclasses import dataclass
import hashlib
import json
import math
import re
import sqlite3
from contextlib import closing
from types import MappingProxyType
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

ID=re.compile(r"[A-Za-z0-9_-]{1,64}")
HEX=re.compile(r"[a-f0-9]{64}")
SIG=re.compile(r"[a-f0-9]{128}")
FIELDS=frozenset(("schema","tenant","request_id","action","source_class","input_sha256","model_sha256",
    "cutoff","issued_at","expires_at","horizon_seconds","probability","supported","target_definition"))

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def finite(x):
    return type(x) in (int,float) and math.isfinite(x)

def fingerprint(key):
    return hashlib.sha256(key.public_bytes(Encoding.Raw,PublicFormat.Raw)).hexdigest()

def identifier(x):
    return isinstance(x,str) and ID.fullmatch(x) is not None

def digest(x):
    return isinstance(x,str) and HEX.fullmatch(x) is not None

@dataclass(frozen=True)
class AdvisoryPolicy:
    tenant: str
    version: str
    signer: Ed25519PublicKey
    models: frozenset
    target_definition: str
    max_age_seconds: int=30
    def __post_init__(self):
        if not all(identifier(x) for x in (self.tenant,self.version,self.target_definition)):
            raise ValueError("Explicit tenant, policy version and target required")
        if not isinstance(self.signer,Ed25519PublicKey):
            raise ValueError("Trusted Garuda signing key required")
        if not isinstance(self.models,frozenset) or not 1<=len(self.models)<=32 or not all(digest(x) for x in self.models):
            raise ValueError("Explicit bounded model allowlist required")
        if type(self.max_age_seconds) is not int or not 1<=self.max_age_seconds<=120:
            raise ValueError("Invalid freshness policy")

class AdvisoryAdmin:
    def __init__(self,path,policies):
        p={}
        for policy in policies:
            if not isinstance(policy,AdvisoryPolicy) or policy.tenant in p:
                raise ValueError("Unique tenant policies required")
            p[policy.tenant]=policy
        if not 1<=len(p)<=32:raise ValueError("Bounded policy map required")
        self.policies=MappingProxyType(p)
        self.path=str(path)
        with closing(self._connect()) as c,c:
            c.execute("""CREATE TABLE IF NOT EXISTS advisory_decisions(
                tenant TEXT NOT NULL, request_id TEXT NOT NULL, request_digest TEXT NOT NULL,
                signer_id TEXT NOT NULL, policy_version TEXT NOT NULL, decided_at REAL NOT NULL,
                expires_at REAL NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL,
                PRIMARY KEY(tenant,request_id))""")
    def _connect(self):
        c=sqlite3.connect(self.path,timeout=2)
        c.row_factory=sqlite3.Row
        return c
    @staticmethod
    def _result(decision,reason,**extra):
        return dict(decision=decision,reason=reason,scope="advisory_review_only",
            execution_authorized=False,containment_authorized=False,
            production_enforcement_verified=False,**extra)
    def review(self,request,signature,*,tenant,clock):
        # Caller must supply server-controlled identity and clock.
        policy=self.policies.get(tenant) if isinstance(tenant,str) else None
        if policy is None:return self._result("REJECT","TENANT_NOT_CONFIGURED")
        if not isinstance(request,dict) or set(request)!=FIELDS:
            return self._result("REJECT","INVALID_REQUEST")
        try:
            r=json.loads(canonical(request))
        except (TypeError,ValueError,OverflowError,RecursionError):
            return self._result("REJECT","INVALID_REQUEST")
        if (r["schema"]!="garuda-advisory-review-v1" or r["tenant"]!=tenant or
            not identifier(r["request_id"]) or not identifier(r["action"]) or
            not identifier(r["target_definition"]) or not identifier(r["source_class"]) or
            not digest(r["input_sha256"]) or not digest(r["model_sha256"]) or
            type(r["supported"]) is not bool or type(r["horizon_seconds"]) is not int or
            r["horizon_seconds"] not in (10,20,30,40,60,120,180,240) or
            not all(finite(r[k]) for k in ("cutoff","issued_at","expires_at")) or
            not 0<r["cutoff"]<=r["issued_at"]<r["expires_at"]<=r["cutoff"]+r["horizon_seconds"] or
            (r["supported"] and (not finite(r["probability"]) or not 0<=r["probability"]<=1)) or
            (not r["supported"] and r["probability"] is not None)):
            return self._result("REJECT","INVALID_REQUEST")
        if not isinstance(signature,str) or not SIG.fullmatch(signature):
            return self._result("REJECT","INVALID_SIGNATURE")
        raw=canonical(r)
        try:policy.signer.verify(bytes.fromhex(signature),raw)
        except InvalidSignature:return self._result("REJECT","INVALID_SIGNATURE")
        rd=hashlib.sha256(raw).hexdigest()
        with closing(self._connect()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            now=clock()
            if not finite(now) or now<=0:return self._result("REJECT","CLOCK_UNAVAILABLE")
            prior=c.execute("SELECT * FROM advisory_decisions WHERE tenant=? AND request_id=?",(tenant,r["request_id"])).fetchone()
            if prior is not None:
                if prior["request_digest"]!=rd:return self._result("REJECT","REQUEST_ID_CONFLICT")
                # Historical approval is never an active authorization.
                return self._result("HISTORICAL_RECORD","ALREADY_REVIEWED",record=dict(prior),active=False)
            if not r["issued_at"]<=now<r["expires_at"] or now-r["cutoff"]>policy.max_age_seconds:
                decision,reason="REJECT","STALE_OR_EXPIRED"
            elif r["action"]!="review_forecast":
                decision,reason="REJECT","ACTION_OUTSIDE_ADVISORY_SCOPE"
            elif r["source_class"]!="live":
                decision,reason="REJECT","NON_LIVE_SOURCE"
            elif r["model_sha256"] not in policy.models or r["target_definition"]!=policy.target_definition:
                decision,reason="REJECT","MODEL_OR_TARGET_NOT_ALLOWED"
            elif not r["supported"]:
                decision,reason="REJECT","MODEL_SUPPORT_UNVERIFIED"
            else:
                # Approval refers only to the advisory evidence envelope.
                # It is not a verdict that an attack occurred, or that a
                # probability is calibrated or a capture was independently verified.
                decision,reason="APPROVE_ADVISORY_RECORD","SIGNED_FRESH_SUPPORTED_ENVELOPE"
            signer=fingerprint(policy.signer)
            c.execute("INSERT INTO advisory_decisions VALUES(?,?,?,?,?,?,?,?,?)",
                (tenant,r["request_id"],rd,signer,policy.version,now,r["expires_at"],decision,reason))
            record=dict(c.execute("SELECT * FROM advisory_decisions WHERE tenant=? AND request_id=?",(tenant,r["request_id"])).fetchone())
            return self._result(decision,reason,record=record,active=False,
                source_signature_verified=True,capture_authenticity_independently_verified=False,
                calibration_independently_verified=False)
