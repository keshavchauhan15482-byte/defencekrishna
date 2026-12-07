"""Actual disposable PostgreSQL integration, never a production database test."""
import os
import unittest
from pathlib import Path
from garuda_v3.vishnu_v1 import Principal,SourceGrant
from garuda_v3.vishnu_postgres import PostgresSnapshotSource,tenant_role
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

@unittest.skipUnless(os.environ.get("VISHNU_TEST_POSTGRES"),"Disposable PostgreSQL required")
class PgIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from psycopg import sql
        from psycopg.types.json import Jsonb
        cls.admin=os.environ["VISHNU_TEST_POSTGRES"]
        # Explicit test-only guard before any DDL.
        info=psycopg.conninfo.conninfo_to_dict(cls.admin)
        if info.get("dbname")!="vishnu_ci" or info.get("host")!="127.0.0.1":
            raise RuntimeError("Only the disposable CI database is permitted")
        password="fixture-only-ci-token-not-a-production-secret"
        with psycopg.connect(cls.admin,autocommit=True) as conn:
            conn.execute(Path("deployment/render/vishnu_schema.sql").read_text())
            cls.urls={}
            for tenant in ("org-a","org-b"):
                role=sql.Identifier(tenant_role(tenant))
                conn.execute(sql.SQL("CREATE ROLE {} LOGIN NOBYPASSRLS NOSUPERUSER NOINHERIT NOCREATEROLE NOREPLICATION PASSWORD {}").format(role,sql.Literal(password)))
                conn.execute(sql.SQL("GRANT USAGE ON SCHEMA vishnu TO {}").format(role))
                conn.execute(sql.SQL("GRANT SELECT ON vishnu.source_snapshots TO {}").format(role))
                cls.urls[tenant]="postgresql://"+tenant_role(tenant)+":"+password+"@127.0.0.1:5432/vishnu_ci"
                f=feed()
                f["fixture_receipts"]["events"][0]["id"]=7 if tenant=="org-a" else 99
                conn.execute("INSERT INTO vishnu.source_snapshots(tenant,scope,observed_at,feed_json) VALUES(%s,%s,%s,%s)",(tenant,"synthetic_fixture_only",NOW,Jsonb(f)))
        cls.reader=cls.urls["org-a"]
    def test_real_tenant_scoped_reader_and_stale(self):
        src=PostgresSnapshotSource(self.urls)
        for tenant,want in (("org-a",7),("org-b",99)):
            p=Principal(tenant,"analyst","analyst")
            g=SourceGrant(tenant,"synthetic_fixture_only",NOW+120)
            self.assertEqual(src(p,g,NOW)["fixture_receipts"]["events"][0]["id"],want)
            self.assertEqual(src(p,g,NOW+61),{})
        with self.assertRaises(PermissionError):src(Principal("org-a","analyst","analyst"),SourceGrant("org-b","synthetic_fixture_only",NOW+60),NOW)
    def test_storage_rls_even_without_app_filter(self):
        import psycopg
        with psycopg.connect(self.reader) as c:
            self.assertEqual(c.execute("SELECT count(*) FROM vishnu.source_snapshots").fetchone()[0],1)
            c.execute("SELECT set_config('vishnu.tenant','org-b',true)")
            self.assertEqual(c.execute("SELECT tenant FROM vishnu.source_snapshots").fetchall(),[("org-a",)])
            self.assertEqual(c.execute("SELECT count(*) FROM vishnu.source_snapshots WHERE tenant='org-b'").fetchone()[0],0)
    def test_privileged_dsn_rejected(self):
        with self.assertRaises(ValueError):PostgresSnapshotSource({"org-a":self.admin})
        with self.assertRaises(ValueError):PostgresSnapshotSource({"org-a":self.urls["org-b"]})
        p=Principal("org-c","analyst","analyst")
        with self.assertRaises(PermissionError):PostgresSnapshotSource(self.urls)(p,SourceGrant("org-c","synthetic_fixture_only",NOW+60),NOW)

    def test_http_dashboard_through_actual_postgres(self):
        import base64
        import hashlib
        import threading
        import urllib.request
        import urllib.error
        from wsgiref.simple_server import make_server
        from garuda_v3.vishnu_service import Accounts,WorkspaceApp
        accounts=Accounts({"alice":{"tenant":"org-a","role":"analyst","token_sha256":hashlib.sha256(b"a"*64).hexdigest()},"bob":{"tenant":"org-b","role":"auditor","token_sha256":hashlib.sha256(b"b"*64).hexdigest()}})
        with make_server("127.0.0.1",0,lambda e,s:[]) as server:
            server.set_app(WorkspaceApp(accounts,PostgresSnapshotSource(self.urls),port=server.server_port,clock=lambda:NOW))
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                def get(query="",user=None,token=None):
                    headers={}
                    if user:headers["Authorization"]="Basic "+base64.b64encode((user+":"+token).encode()).decode()
                    req=urllib.request.Request("http://127.0.0.1:"+str(server.server_port)+"/"+query,headers=headers)
                    try:
                        with opener.open(req,timeout=5) as r:return r.status,r.read().decode(),r.headers
                    except urllib.error.HTTPError as e:
                        with e:return e.code,e.read().decode(),e.headers
                self.assertEqual(get()[0],401)
                status,body,headers=get("?intent=approval&record_id=fixture%3A7","alice","a"*64)
                self.assertEqual(status,200);self.assertIn("fixture:7",body);self.assertNotIn("fixture:99",body)
                self.assertEqual(headers["Cache-Control"],"no-store")
                status,body,_=get("?intent=approval&record_id=fixture%3A99","bob","b"*64)
                self.assertEqual(status,200);self.assertIn("fixture:99",body);self.assertNotIn("fixture:7",body)
                status,body,_=get("?intent=approval&record_id=fixture%3A99","alice","a"*64)
                self.assertEqual(status,503);self.assertNotIn("FIXTURE_SCOPE_DENIED",body)
            finally:
                server.shutdown();thread.join(timeout=5)

if __name__=="__main__":unittest.main()
