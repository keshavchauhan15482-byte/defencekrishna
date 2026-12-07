import hashlib
import unittest
from datetime import datetime,timedelta,timezone
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from garuda_v3.pramaan_tsa import pinned_pem,request_timestamp,commitment_digest
from garuda_v3.pramaan_v1 import seal

class TSATests(unittest.TestCase):
    def test_pin(self):
        k=Ed25519PrivateKey.generate()
        n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"test")])
        cert=x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(datetime.now(timezone.utc)).not_valid_after(datetime.now(timezone.utc)+timedelta(days=1)).sign(k,None)
        pem=cert.public_bytes(Encoding.PEM)
        self.assertEqual(pinned_pem(pem,hashlib.sha256(pem).hexdigest()),pem)
        with self.assertRaises(ValueError):pinned_pem(pem,"0"*64)
    def test_tampered_forecast_never_sent(self):
        key=Ed25519PrivateKey.generate()
        r=dict(forecast_id="f1",tenant="org1",source_class="demo",input_sha256="1"*64,model_sha256="2"*64,cutoff=1000,issued_at=1001,horizon_seconds=10,probability=.4,supported=True,target_definition="test")
        s=seal(r,key)
        self.assertEqual(len(commitment_digest(s)),64)
        with self.assertRaises(ValueError):
            request_timestamp(dict(r,probability=.9),s,key.public_key(),transport=lambda *a:self.fail("network called"))
