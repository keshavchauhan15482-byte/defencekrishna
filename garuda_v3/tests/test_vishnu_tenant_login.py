import unittest
from garuda_v3.vishnu_postgres import PostgresSnapshotSource,tenant_role
from garuda_v3.vishnu_v1 import Principal,SourceGrant
NOW=1000.
class TenantLoginTests(unittest.TestCase):
    def test_wrong_or_shared_login_rejected(self):
        url="postgresql://"+tenant_role("org-a")+":fixture@127.0.0.1/test"
        for m in (url,{"org-b":url},{"org-a":url,"org-b":url}):
            with self.assertRaises(ValueError):PostgresSnapshotSource(m,connect=lambda *a:None)
    def test_unknown_tenant_never_connects(self):
        url="postgresql://"+tenant_role("org-a")+":fixture@127.0.0.1/test"
        src=PostgresSnapshotSource({"org-a":url},connect=lambda *a,**k:self.fail("unexpected connection"))
        with self.assertRaises(PermissionError):src(Principal("org-b","actor","analyst"),SourceGrant("org-b","synthetic_fixture_only",NOW+10),NOW)
    def test_role_name_is_bounded_and_deterministic(self):
        self.assertLessEqual(len(tenant_role("a"*64)),63)
        self.assertNotEqual(tenant_role("org-a"),tenant_role("org-b"))
        with self.assertRaises(ValueError):tenant_role("org/a")
