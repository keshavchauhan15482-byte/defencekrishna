"""Authenticated workspace corrections: real WSGI handlers and durable SQLite."""
import base64
import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode
from garuda_v3.vishnu_service import Accounts,WorkspaceApp
from garuda_v3.vishnu_journal import CorrectionJournal
from garuda_v3.vishnu_v1 import Principal,SourceGrant,VishnuReader
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

class CorrectionWorkspaceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.token="t"*64
        self.accounts=Accounts({name:{"tenant":tenant,"role":role,"token_sha256":hashlib.sha256(self.token.encode()).hexdigest()}
            for name,tenant,role in (("alice","org-a","analyst"),("reviewer","org-a","reviewer"),("other","org-b","reviewer"),("audit","org-a","auditor"))})
        self.j=CorrectionJournal(Path(tmp.name)/"corrections.db")
        self.app=WorkspaceApp(self.accounts,lambda p,g,n:feed(),clock=lambda:NOW,corrections=self.j)
        p=self.accounts.records["alice"][0]
        r=VishnuReader(p,SourceGrant(p.tenant,"synthetic_fixture_only",NOW+30),feed(),now=NOW)
        self.digest=self.j._digest(r.citation(p,"fixture:7",now=NOW))
    def request(self,name,path="/",fields=None):
        auth="Basic "+base64.b64encode((name+":"+self.token).encode()).decode()
        raw=urlencode(fields or {}).encode()
        env=dict(REMOTE_ADDR="127.0.0.1",HTTP_HOST="127.0.0.1:8787",HTTP_AUTHORIZATION=auth,
            PATH_INFO=path,REQUEST_METHOD="POST" if fields is not None else "GET",
            QUERY_STRING="" if fields is not None else "intent=explain_decision&record_id=fixture%3A7",
            CONTENT_TYPE="application/x-www-form-urlencoded",CONTENT_LENGTH=str(len(raw)))
        env["wsgi.input"]=io.BytesIO(raw);result={}
        def start(status,headers):result.update(status=status,headers=dict(headers))
        result["body"]=b"".join(self.app(env,start)).decode()
        return result
    def propose(self,name="alice",**kw):
        args=dict(record_id="fixture:7",field="approval_actor",issue="missing",request_key="request-123456789",
            evidence_digest=self.digest,csrf=self.app._csrf(self.accounts.records[name][0]))
        args.update(kw)
        return self.request(name,"/corrections/request",args)
    def review(self,name="reviewer"):
        return self.request(name,"/corrections/review",dict(record_id="fixture:7",request_key="request-123456789",
            review_key="review-1234567890",outcome="DISPUTE_ACCEPTED",reason="source_confirmation_required",
            csrf=self.app._csrf(self.accounts.records[name][0])))
    def test_end_to_end_correction_and_independent_review(self):
        self.assertIn("Request correction",self.request("alice")["body"])
        self.assertEqual(self.propose()["status"],"303 See Other")
        self.assertIn("AWAITING_REVIEW",self.request("reviewer")["body"])
        self.assertEqual(self.review()["status"],"303 See Other")
        page=self.request("alice")["body"]
        self.assertIn("DISPUTE_ACCEPTED",page)
        self.assertIn("FIXTURE_SCOPE_DENIED",page)
        self.assertIn("Original evidence stays unchanged",page)
    def test_tenant_and_role_isolation(self):
        self.assertEqual(self.propose()["status"],"303 See Other")
        self.assertNotIn("AWAITING_REVIEW",self.request("other")["body"])
        self.assertNotIn("Request correction",self.request("audit")["body"])
        self.assertEqual(self.review("other")["status"],"409 Conflict")
        self.assertEqual(self.review("alice")["status"],"403 Forbidden")
        self.assertEqual(self.propose("audit")["status"],"403 Forbidden")
    def test_stale_and_csrf(self):
        self.assertEqual(self.propose(csrf="bad")["status"],"403 Forbidden")
        self.assertEqual(self.propose(evidence_digest="0"*64)["status"],"409 Conflict")
        self.assertNotIn("AWAITING_REVIEW",self.request("alice")["body"])
