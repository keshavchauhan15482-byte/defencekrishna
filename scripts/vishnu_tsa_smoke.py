"""One external RFC3161 synthetic-only smoke; retains public verification bundle."""
import json
from pathlib import Path
import sys
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from garuda_v3.pramaan_v1 import seal
from garuda_v3.pramaan_tsa import request_timestamp,verify_token
def main():
    folder=Path(sys.argv[1]);folder.mkdir(parents=True,exist_ok=False)
    now=int(time.time());key=Ed25519PrivateKey.generate()
    record=dict(forecast_id="synthetic-ci",tenant="demo-only",source_class="demo",input_sha256="1"*64,model_sha256="2"*64,cutoff=now,issued_at=now,horizon_seconds=240,probability=.4,supported=True,target_definition="fixture-only")
    sealed=seal(record,key)
    report,receipt=request_timestamp(record,sealed,key.public_key())
    for name,data in receipt.items():(folder/name).write_bytes(data)
    (folder/"record.json").write_text(json.dumps(record))
    (folder/"sealed.json").write_text(json.dumps(sealed))
    (folder/"signer.pem").write_bytes(key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo))
    (folder/"report.json").write_text(json.dumps(report,indent=2))
    print(json.dumps(report,indent=2))
    try:verify_token(dict(record,probability=.9),sealed,key.public_key(),receipt["token"],receipt["query"],receipt["ca"],receipt["tsa"])
    except ValueError:pass
    else:raise AssertionError("Tampered record accepted")
if __name__=="__main__":main()
