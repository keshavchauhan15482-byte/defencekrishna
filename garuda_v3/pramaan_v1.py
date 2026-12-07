"""Pramaan local cryptographic receipt primitives, not an external timestamp service.

Trusted public keys must come from an independently administered registry.
An externally supplied witness signature proves only that its key signed the
commitment and claimed time. Real clock independence and event provenance
remain operational evidence, not established by this module.
"""
import hashlib
import json
import math
import re
import secrets
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

HEX=re.compile(r"^[0-9a-f]{64}$")
KEYID=re.compile(r"^[A-Za-z0-9_-]{1,64}$")
FIELDS=frozenset(("forecast_id","tenant","source_class","input_sha256","model_sha256",
    "cutoff","issued_at","horizon_seconds","probability","supported","target_definition"))

def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()

def finite(x):
    return type(x) in (int,float) and math.isfinite(x)

def key_id(key):
    return hashlib.sha256(key.public_bytes(Encoding.Raw,PublicFormat.Raw)).hexdigest()

def validate_record(r):
    if not isinstance(r,dict) or set(r)!=FIELDS:raise ValueError("Unexpected forecast fields")
    for k in ("forecast_id","tenant","target_definition"):
        if not isinstance(r[k],str) or not KEYID.fullmatch(r[k]):raise ValueError("Invalid identifier")
    for k in ("input_sha256","model_sha256"):
        if not isinstance(r[k],str) or not HEX.fullmatch(r[k]):raise ValueError("Invalid digest")
    if r["source_class"] not in ("research","historical_replay","demo","live"):
        raise ValueError("Unknown source class")
    if (not finite(r["cutoff"]) or not finite(r["issued_at"]) or
        not 0<r["cutoff"]<=r["issued_at"] or type(r["horizon_seconds"]) is not int or
        r["horizon_seconds"] not in (10,20,30,40,60,120,180,240) or
        r["issued_at"]>=r["cutoff"]+r["horizon_seconds"]):
        raise ValueError("Invalid forecast window")
    if type(r["supported"]) is not bool:raise ValueError("Explicit support required")
    p=r["probability"]
    if r["supported"]:
        if not finite(p) or not 0<=p<=1:raise ValueError("Invalid probability")
    elif p is not None:raise ValueError("Unsupported forecast must abstain")

def seal(record,signer):
    validate_record(record)
    if not isinstance(signer,Ed25519PrivateKey):raise TypeError("Ed25519 key required")
    salt=secrets.token_hex(32)
    digest=hashlib.sha256(canonical({"domain":"pramaan-v1","salt":salt,"record":record})).hexdigest()
    commitment={"schema":"pramaan-commitment-v1","digest":digest,"signer_key_id":key_id(signer.public_key())}
    return {"commitment":commitment,"signature":signer.sign(canonical(commitment)).hex(),"salt":salt}

def verify(record,sealed,signer_public):
    try:
        validate_record(record)
        if not isinstance(signer_public,Ed25519PublicKey):return False
        salt=sealed["salt"]
        if not isinstance(salt,str) or not HEX.fullmatch(salt):return False
        digest=hashlib.sha256(canonical({"domain":"pramaan-v1","salt":salt,"record":record})).hexdigest()
        expected={"schema":"pramaan-commitment-v1","digest":digest,"signer_key_id":key_id(signer_public)}
        if sealed["commitment"]!=expected:return False
        signer_public.verify(bytes.fromhex(sealed["signature"]),canonical(expected))
        return True
    except (ValueError,TypeError,KeyError,InvalidSignature,OverflowError):
        return False

def verify_witness(sealed,witness,signer_public,witness_public):
    """Check detached witness signature. Does not attest clock independence."""
    try:
        if not isinstance(witness_public,Ed25519PublicKey) or not isinstance(signer_public,Ed25519PublicKey):return False
        if key_id(witness_public)==key_id(signer_public):return False
        payload=witness["payload"]
        if set(payload)!={"schema","digest","witness_key_id","witnessed_at","clock_uncertainty_seconds"}:return False
        if (payload["schema"]!="pramaan-witness-v1" or payload["digest"]!=sealed["commitment"]["digest"] or
            payload["witness_key_id"]!=key_id(witness_public) or not finite(payload["witnessed_at"]) or
            payload["witnessed_at"]<=0 or not finite(payload["clock_uncertainty_seconds"]) or
            not 0<=payload["clock_uncertainty_seconds"]<=60):return False
        witness_public.verify(bytes.fromhex(witness["signature"]),canonical(payload))
        return True
    except (ValueError,TypeError,KeyError,InvalidSignature,OverflowError):
        return False

def inspect(record,sealed,signer_public,*,witness=None,witness_public=None):
    valid=verify(record,sealed,signer_public)
    witnessed=valid and witness is not None and verify_witness(sealed,witness,signer_public,witness_public)
    return {"record_integrity":valid,"witness_signature_valid":bool(witnessed),
        "independent_timestamp_verified":False,"early_warning_verified":False,
        "precompromise_verified":False,"deployment_authorized":False}
