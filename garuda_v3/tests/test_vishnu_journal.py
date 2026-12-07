import tempfile
from pathlib import Path
import sqlite3
import unittest
from garuda_v3.vishnu_v1 import Principal,SourceGrant,VishnuReader,EvidenceUnavailable
from garuda_v3.vishnu_journal import CorrectionJournal,CorrectionConflict
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

class CorrectionTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.path=Path(t.name)/"journal.db"
        self.j=CorrectionJournal(self.path)
        self.p=Principal("org-a","analyst","analyst")
        self.r=self.reader(self.p)
    def reader(self,p):
        return VishnuReader(p,SourceGrant(p.tenant,"synthetic_fixture_only",NOW+120),feed(),now=NOW)
    def submit(self,**kw):
        args=dict(field="approval_actor",issue="missing",request_key="request-123456789",now=NOW)
        args.update(kw)
        return self.j.request(self.r,self.p,"fixture:7",**args)
    def test_persistent_request_and_unchanged_evidence(self):
        rec=self.submit()
        self.assertEqual(rec["state"],"AWAITING_REVIEW")
        self.assertFalse(rec["source_changed"])
        self.assertFalse(rec["model_retrained"])
        self.assertIsNone(self.r.citation(self.p,"fixture:7",now=NOW)["approval_actor"])
        self.assertEqual(CorrectionJournal(self.path).history(self.r,self.p,"fixture:7",now=NOW),[rec])
    def test_duplicate_idempotent_and_conflict(self):
        self.assertEqual(self.submit(),self.submit(now=NOW+1))
        with self.assertRaises(CorrectionConflict):self.submit(issue="incorrect")
        with sqlite3.connect(self.path) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM vishnu_correction_requests").fetchone()[0],1)
            self.assertEqual(c.execute("SELECT COUNT(*) FROM vishnu_correction_audit").fetchone()[0],1)
    def test_tenant_history_isolation(self):
        self.submit()
        p=Principal("org-b","analyst","analyst")
        self.assertEqual(self.j.history(self.reader(p),p,"fixture:7",now=NOW),[])
        with self.assertRaises(PermissionError):self.j.history(self.r,p,"fixture:7",now=NOW)
    def test_auditor_cannot_write(self):
        p=Principal("org-a","auditor","auditor")
        with self.assertRaises(PermissionError):
            self.j.request(self.reader(p),p,"fixture:7",field="approval_actor",issue="missing",request_key="request-123456789",now=NOW)
    def test_invalid_or_stale_requests(self):
        for kw in ({"field":"arbitrary text"},{"request_key":"short"},{"issue":"free text"}):
            with self.assertRaises(ValueError):self.submit(**kw)
        with self.assertRaises(EvidenceUnavailable):self.submit(now=NOW+60)
    def test_request_and_audit_atomic(self):
        with sqlite3.connect(self.path) as c:
            c.execute("CREATE TRIGGER reject_audit BEFORE INSERT ON vishnu_correction_audit BEGIN SELECT RAISE(ABORT,'fixture failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):self.submit()
        with sqlite3.connect(self.path) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM vishnu_correction_requests").fetchone()[0],0)

    def review(self, p=None, **kw):
        p=p or Principal("org-a","reviewer-2","reviewer")
        args=dict(request_key="request-123456789",review_key="review-1234567890",
                  outcome="DISPUTE_ACCEPTED",reason="source_confirmation_required",now=NOW+2)
        args.update(kw)
        return self.j.review(self.reader(p),p,"fixture:7",**args)
    def test_review_persistent_and_nonexecuting(self):
        self.submit()
        result=self.review()
        self.assertEqual(result["state"],"DISPUTE_ACCEPTED")
        self.assertTrue(result["source_refresh_required"])
        self.assertFalse(result["source_changed"])
        self.assertFalse(result["execution_authorized"])
        self.assertEqual(self.j.history(self.r,self.p,"fixture:7",now=NOW+2),[result])
        self.assertEqual(self.review(now=NOW+3),result)
        with self.assertRaises(CorrectionConflict):self.review(outcome="DISPUTE_REJECTED")
    def test_no_self_review_or_cross_tenant_review(self):
        self.submit()
        with self.assertRaises(PermissionError):self.review(Principal("org-a","analyst","reviewer"))
        with self.assertRaises(PermissionError):self.review(self.p)
        with self.assertRaises(CorrectionConflict):self.review(Principal("org-b","reviewer-2","reviewer"))
    def test_review_atomic(self):
        self.submit()
        with sqlite3.connect(self.path) as c:
            c.execute("CREATE TRIGGER reject_review BEFORE INSERT ON vishnu_correction_audit WHEN NEW.event='DISPUTE_ACCEPTED' BEGIN SELECT RAISE(ABORT,'fixture failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):self.review()
        self.assertEqual(self.j.history(self.r,self.p,"fixture:7",now=NOW+2)[0]["state"],"AWAITING_REVIEW")
    def test_source_version_conflict(self):
        self.submit()
        p=Principal("org-a","reviewer-2","reviewer")
        f=feed();f["fixture_receipts"]["events"][0]["observed_at"]=NOW-5
        r=VishnuReader(p,SourceGrant(p.tenant,"synthetic_fixture_only",NOW+120),f,now=NOW)
        with self.assertRaises(CorrectionConflict):
            self.j.review(r,p,"fixture:7",request_key="request-123456789",review_key="review-1234567890",
                outcome="DISPUTE_ACCEPTED",reason="evidence_conflict",now=NOW+2)
