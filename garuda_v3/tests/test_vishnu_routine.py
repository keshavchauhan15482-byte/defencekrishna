import tempfile
import sqlite3
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from garuda_v3.pramaan_v1 import canonical,key_id
from garuda_v3.vishnu_v1 import Principal,SourceGrant,VishnuReader
from garuda_v3.vishnu_routine import RoutineQueue,ACTION
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

class RoutineTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.key=Ed25519PrivateKey.generate()
        self.queue=RoutineQueue(Path(t.name)/"queue.db",self.key.public_key())
        self.p=Principal("org-a","analyst","analyst")
        f=feed();f["fixture_receipts"]["events"].append(dict(f["fixture_receipts"]["events"][0],id=8))
        self.r=VishnuReader(self.p,SourceGrant("org-a","synthetic_fixture_only",NOW+60),f,now=NOW)
        self.g=dict(schema="vishnu-l2-fixture-review-v1",grant_id="g1",tenant="org-a",actor="analyst",action=ACTION,
            reviewer_key_id=key_id(self.key.public_key()),issued_at=NOW-10,expires_at=NOW+30,max_tickets=1)
    def submit(self,request_id="r1",record_id="fixture:7",grant=None,signature=None,clock=None):
        g=self.g if grant is None else grant
        return self.queue.submit(self.r,self.p,record_id,request_id,g,signature or self.key.sign(canonical(g)).hex(),now=NOW,clock=clock or (lambda:NOW))
    def test_duplicate_retry_budget(self):
        a=self.submit();self.assertTrue(a["effect_created"])
        b=self.submit();self.assertEqual(b["reason"],"idempotent_retry")
        c=self.submit("r2");self.assertFalse(c["effect_created"]);self.assertEqual(c["ticket_id"],a["ticket_id"])
        self.assertEqual(self.submit("r3","fixture:8")["reason"],"ticket_budget_exhausted")
        self.assertEqual(self.submit("r1","fixture:8")["reason"],"request_identity_conflict")
    def test_reject_invalid_approval(self):
        for changes in ({"tenant":"org-b"},{"expires_at":NOW},{"action":"lockdown"},{"actor":"other"}):
            self.assertEqual(self.submit(grant=dict(self.g,**changes))["verdict"],"DENY")
        self.assertEqual(self.submit(signature="00"*64)["verdict"],"DENY")
        self.assertEqual(self.submit(record_id="fixture:999")["verdict"],"DENY")
    def test_recheck_expiry_before_commit(self):
        self.assertEqual(self.submit(clock=lambda:NOW+30)["reason"],"expired_or_changed_at_commit")
        self.assertTrue(self.submit()["effect_created"])
    def test_grant_id_cannot_change_budget(self):
        self.submit()
        self.assertEqual(self.submit("r2","fixture:8",grant=dict(self.g,max_tickets=2))["reason"],"grant_identity_conflict")

    def test_request_receipt_failure_rolls_back_ticket(self):
        with sqlite3.connect(self.queue.path) as c:
            c.execute("CREATE TRIGGER reject_receipt BEFORE INSERT ON vishnu_routine_requests BEGIN SELECT RAISE(ABORT,'fixture failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):self.submit()
        with sqlite3.connect(self.queue.path) as c:
            for table in ("vishnu_routine_tickets","vishnu_routine_grants","vishnu_routine_requests"):
                self.assertEqual(c.execute("SELECT COUNT(*) FROM "+table).fetchone()[0],0)
