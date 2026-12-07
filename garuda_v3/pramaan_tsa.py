"""RFC 3161 timestamp of Pramaan signed commitments, not raw forecast data.

FreeTSA public certificate hashes pinned to publisher's 2026-12-04 listing.
No automatic endpoint switching, trust-on-first-use, or production scheduling.
A valid token dates the commitment, not a successful incident prediction.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.request
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from .pramaan_v1 import canonical,verify
from .vishnu_llm import NoRedirect

BASE="https://freetsa.org"
CA_HASH="2151b61137ffa86bf664691ba67e7da0b19f98c758e3d228d5d8ebf27e044438"
TSA_HASH="8bfb0305bb64e2571ca507552ef3245cb1c2fee8728e0ff8689225081ea13467"
MAX=65536
def pinned_pem(raw,expected):
    if not isinstance(raw,bytes) or not 0<len(raw)<=MAX:raise ValueError("Invalid certificate")
    cert=x509.load_pem_x509_certificate(raw) if b"-----BEGIN CERTIFICATE-----" in raw else x509.load_der_x509_certificate(raw)
    if expected not in (hashlib.sha256(raw).hexdigest(),hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()):
        raise ValueError("Timestamp certificate pin mismatch; independent review required")
    return cert.public_bytes(Encoding.PEM)
def http(path,body=None):
    if path not in ("/files/cacert.pem","/files/tsa.crt","/tsr"):raise ValueError("Unknown TSA endpoint")
    if (path=="/tsr")!=(body is not None):raise ValueError("Invalid timestamp request")
    req=urllib.request.Request(BASE+path,data=body,headers={"Content-Type":"application/timestamp-query"} if body is not None else {})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(req,timeout=20) as r:
        raw=r.read(MAX+1)
        if r.status!=200 or not 0<len(raw)<=MAX:raise ValueError("Invalid timestamp response")
        return raw
def openssl(*args):
    env=dict(os.environ,LC_ALL="C")
    p=subprocess.run(["openssl","ts",*map(str,args)],capture_output=True,timeout=15,env=env)
    if p.returncode!=0:raise ValueError("OpenSSL timestamp operation failed")
    return p.stdout.decode("utf-8",errors="replace")
def commitment_digest(sealed):
    # Salt and private record are not sent. Timestamp both commitment and signature.
    return hashlib.sha256(canonical({"commitment":sealed["commitment"],"signature":sealed["signature"]})).hexdigest()
def verify_token(record,sealed,signer_public,token,query,ca,tsa):
    if not verify(record,sealed,signer_public):raise ValueError("Invalid signed forecast record")
    for b in (token,query):
        if not isinstance(b,bytes) or not 0<len(b)<=MAX:raise ValueError("Invalid timestamp bytes")
    digest=commitment_digest(sealed)
    with tempfile.TemporaryDirectory(prefix="pramaan-tsa-") as folder:
        p=Path(folder)
        (p/"ca.pem").write_bytes(pinned_pem(ca,CA_HASH));(p/"tsa.pem").write_bytes(pinned_pem(tsa,TSA_HASH))
        (p/"receipt.tsr").write_bytes(token);(p/"request.tsq").write_bytes(query)
        common=("-in",p/"receipt.tsr","-CAfile",p/"ca.pem","-untrusted",p/"tsa.pem")
        openssl("-verify",*common,"-queryfile",p/"request.tsq")
        openssl("-verify",*common,"-digest",digest)
        output=openssl("-reply","-in",p/"receipt.tsr","-text")
        m=re.search(r"^Time stamp:\s*(.+)$",output,re.M)
        if not m:raise ValueError("Signed timestamp unavailable")
        return {"provider":"FreeTSA","rfc3161_signature_and_digest_verified":True,"signed_time":m.group(1),
            "commitment_sha256":digest,"event_provenance_verified":False,"early_warning_verified":False,
            "precompromise_verified":False,"production_qualified":False}
def request_timestamp(record,sealed,signer_public,*,transport=http):
    if not verify(record,sealed,signer_public):raise ValueError("Invalid signed forecast record")
    ca=transport("/files/cacert.pem");tsa=transport("/files/tsa.crt")
    pinned_pem(ca,CA_HASH);pinned_pem(tsa,TSA_HASH)
    with tempfile.TemporaryDirectory(prefix="pramaan-query-") as folder:
        q=Path(folder)/"request.tsq"
        openssl("-query","-sha256","-digest",commitment_digest(sealed),"-cert","-out",q)
        query=q.read_bytes()
    token=transport("/tsr",query)
    report=verify_token(record,sealed,signer_public,token,query,ca,tsa)
    return report,{"query":query,"token":token,"ca":ca,"tsa":tsa}
