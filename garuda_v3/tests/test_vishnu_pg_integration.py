"""Actual disposable PostgreSQL integration, never a production database test."""
import os
import unittest
from pathlib import Path
from garuda_v3.vishnu_v1 import Principal,SourceGrant
from garuda_v3.vishnu_postgres import PostgresSnapshotSource
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

@unittest.skipUnless(os.environ.get("VISHNU_TEST_POSTGRES"),"Disposable PostgreSQL required")
class PgIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from psycopg.conninfo import make_conninfo
        from psycopg.types.json import Jsonb
        cls.admin=os.environ["VISHNU_TEST_POSTGRES"]
        # Explicit test-only guard before any DDL.
        info=psycopg.conninfo.conninfo_to_dict(cls.admin)
        if info.get("dbname")!="vishnu_ci" or info.get("host")!="127.0.0.1":
            raise RuntimeError("Only the disposable CI database is permitted")
        password="fixture-only-ci-token-not-a-production-secret"
        with psycopg.connect(cls.admin,autocommit=True) as conn:
            conn.execute("CREATE ROLE vishnu_ci_reader LOGIN NOBYPASSRLS NOSUPERUSER NOINHERIT PASSWORD 'fixture-only-ci-token-not-a-production-secret'")
            conn.execute(Path("deployment/render/vishnu_schema.sql").read_text())
            conn.execute("GRANT USAGE ON SCHEMA vishnu TO vishnu_ci_reader")
            conn.execute("GRANT SELECT ON vishnu.source_snapshots TO vishnu_ci_reader")
            for tenant in ("org-a","org-b"):
                f=feed()
                f["fixture_receipts"]["events"][0]["id"]=7 if tenant=="org-a" else 99
                conn.execute("INSERT INTO vishnu.source_snapshots(tenant,scope,observed_at,feed_json) VALUES(%s,%s,%s,%s)",(tenant,"synthetic_fixture_only",NOW,Jsonb(f)))
        cls.reader=make_conninfo(cls.admin,user="vishnu_ci_reader",password=password)
        # PostgresSnapshotSource expects URL; equivalent test-only DSN.
        cls.url="postgresql://vishnu_ci_reader:"+password+"@127.0.0.1:5432/vishnu_ci"
    def test_real_tenant_scoped_reader_and_stale(self):
        src=PostgresSnapshotSource(self.url)
        for tenant,want in (("org-a",7),("org-b",99)):
            p=Principal(tenant,"analyst","analyst")
            g=SourceGrant(tenant,"synthetic_fixture_only",NOW+120)
            self.assertEqual(src(p,g,NOW)["fixture_receipts"]["events"][0]["id"],want)
            self.assertEqual(src(p,g,NOW+61),{})
        with self.assertRaises(PermissionError):src(Principal("org-a","analyst","analyst"),SourceGrant("org-b","synthetic_fixture_only",NOW+60),NOW)
    def test_storage_rls_even_without_app_filter(self):
        import psycopg
        with psycopg.connect(self.reader) as c:
            self.assertEqual(c.execute("SELECT count(*) FROM vishnu.source_snapshots").fetchone()[0],0)
            c.execute("SELECT set_config('vishnu.tenant','org-a',true)")
            self.assertEqual(c.execute("SELECT tenant FROM vishnu.source_snapshots").fetchall(),[("org-a",)])
            self.assertEqual(c.execute("SELECT count(*) FROM vishnu.source_snapshots WHERE tenant='org-b'").fetchone()[0],0)
    def test_privileged_dsn_rejected(self):
        src=PostgresSnapshotSource(self.admin)
        p=Principal("org-a","analyst","analyst")
        with self.assertRaises(PermissionError):src(p,SourceGrant("org-a","synthetic_fixture_only",NOW+60),NOW)

if __name__=="__main__":unittest.main()
