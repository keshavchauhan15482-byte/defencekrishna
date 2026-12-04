import json
import unittest
from garuda_v3.vishnu_v1 import Principal,SourceGrant,VishnuReader,EvidenceUnavailable
from garuda_v3.vishnu_answer import select_case
from garuda_v3.vishnu_workspace import workspace
from garuda_v3.vishnu_llm import ask,PlannerUnavailable
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

class WorkspacePlannerTests(unittest.TestCase):
    def setUp(self):
        self.p=Principal("org-a","analyst","analyst")
        self.r=VishnuReader(self.p,SourceGrant("org-a","synthetic_fixture_only",NOW+120),feed(),now=NOW)
    def test_workspace_navigation(self):
        s=workspace(self.r,self.p,now=NOW)
        self.assertIn("RECORD_VIEWER_NO_LLM",s)
        self.assertIn("fixture%3A7",s)
        self.assertIn("Not a daily incident total",s)
        s=workspace(self.r,self.p,now=NOW,record_id="fixture:7",intent="approval")
        self.assertIn("FIXTURE_SCOPE_DENIED",s)
        self.assertIn("Approval kisne diya",s)
    def test_access_and_expiry(self):
        with self.assertRaises(PermissionError):workspace(self.r,Principal("org-b","analyst","analyst"),now=NOW)
        with self.assertRaises(EvidenceUnavailable):workspace(self.r,self.p,now=NOW+60)
        with self.assertRaises(ValueError):workspace(self.r,self.p,now=NOW,intent="lockdown")
    def test_escaping(self):
        p=Principal("<script>alert(1)</script>","analyst","analyst")
        r=VishnuReader(p,SourceGrant(p.tenant,"synthetic_fixture_only",NOW+120),feed(),now=NOW)
        s=workspace(r,p,now=NOW,csrf="x<y")
        self.assertNotIn("<script>",s)
        self.assertIn("&lt;script&gt;",s)
    def test_local_planner_mock(self):
        def transport(req):
            self.assertNotIn("org-a",str(req))
            self.assertFalse(req["stream"])
            return {"message":{"content":json.dumps({"intent":"approval","receipt_id":"fixture:7"})}}
        r=ask(self.r,self.p,"Ye kisne approve kiya?",now=NOW,context=select_case(self.r,self.p,"fixture:7",now=NOW),model="local-model",transport=transport)
        self.assertEqual(r["mode"],"LOCAL_LLM_PLANNER_VERIFIED_RECORDS")
        self.assertIsNone(r["citations"][0]["approval_actor"])
    def test_invalid_plan_rejected(self):
        for plan in ({"intent":"lockdown","receipt_id":"fixture:7"},{"intent":"approval","receipt_id":"fixture:999"},{"intent":"approval","receipt_id":"fixture:7","fact":"admin"}):
            with self.assertRaises(PlannerUnavailable):
                ask(self.r,self.p,"Question",now=NOW,model="local-model",transport=lambda req:{"message":{"content":json.dumps(plan)}})
