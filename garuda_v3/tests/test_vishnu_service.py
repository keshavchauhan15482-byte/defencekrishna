import base64
import hashlib
import io
import unittest
import tempfile
from pathlib import Path
from garuda_v3.vishnu_proactive import BriefingPolicy,ProactiveJournal
from garuda_v3.vishnu_tick import run_once
from unittest.mock import patch
from urllib.parse import urlencode
from garuda_v3.vishnu_llm import PlannerUnavailable
from garuda_v3.vishnu_service import Accounts,WorkspaceApp
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.token="a"*64
        accounts=Accounts({"alice":{"tenant":"org-a","role":"analyst","token_sha256":hashlib.sha256(self.token.encode()).hexdigest()},"bob":{"tenant":"org-b","role":"auditor","token_sha256":hashlib.sha256(("b"*64).encode()).hexdigest()}})
        self.calls=[]
        def source(p,g,now):
            self.calls.append(p.tenant)
            return feed() if p.tenant=="org-a" else {}
        self.app=WorkspaceApp(accounts,source,clock=lambda:NOW)
    def request(self,auth=True,user="alice",token=None,query="",method="GET",**extra):
        env={"REMOTE_ADDR":"127.0.0.1","HTTP_HOST":"127.0.0.1:8787","PATH_INFO":"/","REQUEST_METHOD":method,"QUERY_STRING":query,"wsgi.input":io.BytesIO(b"")}
        if auth:env["HTTP_AUTHORIZATION"]="Basic "+base64.b64encode((user+":"+(token or self.token)).encode()).decode()
        env.update(extra)
        result={}
        def start(status,headers):result.update(status=status,headers=dict(headers))
        result["body"]=b"".join(self.app(env,start)).decode()
        return result
    def test_auth_and_tenant_scope(self):
        self.assertEqual(self.request(auth=False)["status"],"401 Unauthorized")
        self.assertEqual(self.request(token="x"*64)["status"],"401 Unauthorized")
        self.assertEqual(self.calls,[])
        a=self.request(query="intent=approval&record_id=fixture%3A7")
        self.assertEqual(a["status"],"200 OK")
        self.assertIn("FIXTURE_SCOPE_DENIED",a["body"])
        b=self.request(user="bob",token="b"*64)
        self.assertEqual(b["status"],"200 OK")
        self.assertNotIn("FIXTURE_SCOPE_DENIED",b["body"])
        self.assertEqual(self.calls,["org-a","org-b"])
    def test_no_scope_override(self):
        self.assertEqual(self.request(query="tenant=org-b")["status"],"400 Bad Request")
        self.assertEqual(self.request(user="bob",token="b"*64,query="record_id=fixture%3A7&intent=approval")["status"],"503 Service Unavailable")
    def test_origin_and_loopback(self):
        self.assertEqual(self.request(HTTP_HOST="example.com")["status"],"403 Forbidden")
        self.assertEqual(self.request(REMOTE_ADDR="192.0.2.2")["status"],"403 Forbidden")
        self.assertEqual(self.request(HTTP_ORIGIN="https://example.com")["status"],"403 Forbidden")
        self.assertEqual(self.calls,[])
    def test_no_execution_or_model_without_opt_in(self):
        self.assertEqual(self.request(method="POST")["status"],"403 Forbidden")
        self.assertEqual(self.request(query="intent=lockdown")["status"],"400 Bad Request")
        r=self.request()
        self.assertEqual(r["headers"]["Cache-Control"],"no-store")
        self.assertIn("frame-ancestors 'none'",r["headers"]["Content-Security-Policy"])

    def post(self,**fields):
        self.app.model="qwen2.5:0.5b"
        p=self.app.accounts.authenticate("Basic "+base64.b64encode(("alice:"+self.token).encode()).decode())
        args={"question":"Who approved?","language":"en","record_id":"fixture:7","csrf":self.app._csrf(p)}
        args.update(fields)
        raw=urlencode(args).encode()
        return self.request(method="POST",CONTENT_TYPE="application/x-www-form-urlencoded",CONTENT_LENGTH=str(len(raw)),**{"wsgi.input":io.BytesIO(raw)})
    def test_post_csrf_before_source(self):
        self.assertEqual(self.post(csrf="bad")["status"],"403 Forbidden")
        self.assertEqual(self.calls,[])
    def test_llm_unavailable_record_viewer(self):
        with patch("garuda_v3.vishnu_service.ask",side_effect=PlannerUnavailable("offline")):
            r=self.post()
        self.assertEqual(r["status"],"200 OK")
        self.assertIn("RECORD_VIEWER_NO_LLM",r["body"])
        self.assertIn("Language model unavailable",r["body"])
        self.assertEqual(self.calls,["org-a","org-a"])
    def test_changed_evidence_after_planner_withheld(self):
        def changed(p,g,now):
            self.calls.append(p.tenant)
            f=feed()
            if len(self.calls)>1:f["fixture_receipts"]["events"][0]["observed_at"]=NOW-5
            return f
        self.app.source=changed
        with patch("garuda_v3.vishnu_service.ask",return_value={"intent":"approval","receipt_id":"fixture:7"}):
            r=self.post()
        self.assertEqual(r["status"],"503 Service Unavailable")
        self.assertNotIn("FIXTURE_SCOPE_DENIED",r["body"])
    def test_post_refreshes_pattern_counts(self):
        def changed(p,g,now):
            self.calls.append(p.tenant)
            f=feed()
            if len(self.calls)>1:f["pattern_memory"]["patterns_saved"]=3
            return f
        self.app.source=changed
        with patch("garuda_v3.vishnu_service.ask",return_value={"intent":"changes","receipt_id":None,"text":"untrusted planner text"}):
            r=self.post(record_id="")
        self.assertEqual(r["status"],"200 OK")
        self.assertIn("LOCAL_LLM_PLANNER_VERIFIED_RECORDS",r["body"])
        self.assertIn("Fixture profiles</dt><dd>3</dd>",r["body"])
        self.assertNotIn("untrusted planner text",r["body"])

    def setup_proactive(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.app.proactive=ProactiveJournal(Path(tmp.name)/"alerts.db",[BriefingPolicy("org-a","alice","UTC",0,0,0)])
        result=run_once(self.app.accounts,self.app.source,self.app.proactive,clock=lambda:NOW)
        self.assertEqual(result["outcomes"],[{"status":"RECORDED_SOURCE_HEALTH"}])
        self.assertFalse(result["external_delivery"])
    def test_proactive_view_tenant_scope(self):
        self.setup_proactive()
        a=self.request()
        self.assertIn("Source health alert queue",a["body"])
        self.assertIn("Acknowledge health alert",a["body"])
        self.assertIn("Historical daily briefing",a["body"])
        b=self.request(user="bob",token="b"*64)
        self.assertNotIn("Source health alert queue",b["body"])
    def test_acknowledgement_csrf_and_role(self):
        self.setup_proactive()
        def post(user,token,csrf):
            data=urlencode({"alert_id":"1","csrf":csrf}).encode()
            return self.request(user=user,token=token,method="POST",PATH_INFO="/alerts/ack",CONTENT_TYPE="application/x-www-form-urlencoded",CONTENT_LENGTH=str(len(data)),**{"wsgi.input":io.BytesIO(data)})
        p=self.app.accounts.records["alice"][0]
        self.assertEqual(post("alice",self.token,"invalid")["status"],"403 Forbidden")
        self.assertEqual(post("bob","b"*64,self.app._csrf(self.app.accounts.records["bob"][0]))["status"],"403 Forbidden")
        self.assertEqual(post("alice",self.token,self.app._csrf(p))["status"],"303 See Other")
        self.assertNotIn("Acknowledge health alert",self.request()["body"])
    def test_scheduler_source_failure_records_unavailable(self):
        self.setup_proactive()
        def down(*args):raise RuntimeError("unavailable")
        r=run_once(self.app.accounts,down,self.app.proactive,clock=lambda:NOW+1)
        self.assertEqual(r["outcomes"],[{"status":"RECORDED_SOURCE_HEALTH"}])
        self.assertFalse(r["execution_authorized"])
