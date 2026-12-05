"""Internal cryptographic and persistence regression checks, not live metrics."""
import tempfile
import unittest
import sqlite3
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from garuda_v3.vishnu_advisory_admin import AdvisoryAdmin,AdvisoryPolicy,canonical

class AdminTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.path=Path(t.name)/"admin.db"
        self.key=Ed25519PrivateKey.generate()
        self.other=Ed25519PrivateKey.generate()
        self.policies=[AdvisoryPolicy("org-a","v1",self.key.public_key(),frozenset({"a"*64}),"malicious_flow"),
            AdvisoryPolicy("org-b","v1",self.other.public_key(),frozenset({"a"*64}),"malicious_flow")]
        self.admin=AdvisoryAdmin(self.path,self.policies)
        self.r=dict(schema="garuda-advisory-review-v1",tenant="org-a",request_id="req1",action="review_forecast",
            source_class="live",input_sha256="b"*64,model_sha256="a"*64,cutoff=1000,issued_at=1001,
            expires_at=1010,horizon_seconds=10,probability=.25,supported=True,target_definition="malicious_flow")
    def review(self,r=None,tenant="org-a",key=None,now=1002,signature=None):
        r=self.r if r is None else r
        key=key or self.key
        return self.admin.review(r,signature if signature is not None else key.sign(canonical(r)).hex(),tenant=tenant,clock=lambda:now)
    def test_signed_advisory_restart_replay(self):
        result=self.review()
        self.assertEqual(result["decision"],"APPROVE_ADVISORY_RECORD")
        self.assertFalse(result["execution_authorized"])
        self.assertFalse(result["capture_authenticity_independently_verified"])
        self.admin=AdvisoryAdmin(self.path,self.policies)
        replay=self.review(now=1011)
        self.assertEqual(replay["decision"],"HISTORICAL_RECORD")
        self.assertEqual(replay["record"],result["record"])
        self.assertFalse(replay["active"])
    def test_reject_invalid_signature_and_cross_tenant(self):
        self.assertEqual(self.review(signature="00"*64)["reason"],"INVALID_SIGNATURE")
        self.assertEqual(self.review(tenant="org-b")["reason"],"INVALID_REQUEST")
        self.assertEqual(self.review(dict(self.r,tenant="org-b"),tenant="org-b")["reason"],"INVALID_SIGNATURE")
        with sqlite3.connect(self.path) as c:self.assertEqual(c.execute("SELECT count(*) FROM advisory_decisions").fetchone()[0],0)
    def test_deny_unsupported_expired_and_privileged(self):
        for i,(changes,reason) in enumerate([
            ({"supported":False,"probability":None},"MODEL_SUPPORT_UNVERIFIED"),
            ({"source_class":"historical_replay"},"NON_LIVE_SOURCE"),
            ({"action":"contain_ip"},"ACTION_OUTSIDE_ADVISORY_SCOPE"),
            ({"model_sha256":"c"*64},"MODEL_OR_TARGET_NOT_ALLOWED"),
            ({"target_definition":"other"},"MODEL_OR_TARGET_NOT_ALLOWED")]):
            r=dict(self.r,request_id=f"req{i+2}",**changes)
            a=self.review(r)
            self.assertEqual(a["reason"],reason)
            self.assertFalse(a["execution_authorized"])
        self.assertEqual(self.review(now=1010)["reason"],"STALE_OR_EXPIRED")
    def test_request_id_conflict(self):
        self.review()
        a=self.review(dict(self.r,probability=.5))
        self.assertEqual(a["reason"],"REQUEST_ID_CONFLICT")
    def test_atomic_audit_failure(self):
        with sqlite3.connect(self.path) as c:
            c.execute("CREATE TRIGGER fail_audit BEFORE INSERT ON advisory_decisions BEGIN SELECT RAISE(ABORT,'test'); END")
        with self.assertRaises(sqlite3.IntegrityError):self.review()
        with sqlite3.connect(self.path) as c:self.assertEqual(c.execute("SELECT count(*) FROM advisory_decisions").fetchone()[0],0)
