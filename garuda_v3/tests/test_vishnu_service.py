import base64
import hashlib
import io
import unittest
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
