import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from garuda_v3.pramaan_v1 import seal,verify,inspect,key_id,canonical

class PramaanTests(unittest.TestCase):
    def setUp(self):
        self.signer=Ed25519PrivateKey.generate()
        self.witness=Ed25519PrivateKey.generate()
        self.r=dict(forecast_id="f1",tenant="org1",source_class="research",input_sha256="1"*64,
            model_sha256="2"*64,cutoff=1000,issued_at=1001,horizon_seconds=10,
            probability=.4,supported=True,target_definition="state-risk-v1")
    def witness_receipt(self,s,key):
        p=dict(schema="pramaan-witness-v1",digest=s["commitment"]["digest"],
            witness_key_id=key_id(key.public_key()),witnessed_at=1002,clock_uncertainty_seconds=.1)
        return {"payload":p,"signature":key.sign(canonical(p)).hex()}
    def test_integrity_and_salt(self):
        a,b=seal(self.r,self.signer),seal(self.r,self.signer)
        self.assertNotEqual(a["commitment"]["digest"],b["commitment"]["digest"])
        self.assertTrue(verify(self.r,a,self.signer.public_key()))
        for k,v in (("probability",.9),("tenant","org2"),("issued_at",1002)):
            self.assertFalse(verify(dict(self.r,**{k:v}),a,self.signer.public_key()))
    def test_signature_and_wrong_key(self):
        a=seal(self.r,self.signer)
        self.assertFalse(verify(self.r,a,self.witness.public_key()))
        a["signature"]="00"*64
        self.assertFalse(verify(self.r,a,self.signer.public_key()))
    def test_witness_signature_is_not_timing_proof(self):
        a=seal(self.r,self.signer)
        b=self.witness_receipt(a,self.witness)
        report=inspect(self.r,a,self.signer.public_key(),witness=b,witness_public=self.witness.public_key())
        self.assertTrue(report["witness_signature_valid"])
        self.assertFalse(report["independent_timestamp_verified"])
        self.assertFalse(report["early_warning_verified"])
        b["payload"]["witnessed_at"]=999
        self.assertFalse(inspect(self.r,a,self.signer.public_key(),witness=b,witness_public=self.witness.public_key())["witness_signature_valid"])
    def test_same_key_not_witness(self):
        a=seal(self.r,self.signer)
        b=self.witness_receipt(a,self.signer)
        self.assertFalse(inspect(self.r,a,self.signer.public_key(),witness=b,witness_public=self.signer.public_key())["witness_signature_valid"])
    def test_unsupported_and_expired(self):
        for changes in ({"supported":False},{"issued_at":1010},{"probability":float("nan")},{"horizon_seconds":5}):
            with self.assertRaises(ValueError):seal(dict(self.r,**changes),self.signer)
        r=dict(self.r,supported=False,probability=None)
        self.assertTrue(verify(r,seal(r,self.signer),self.signer.public_key()))
