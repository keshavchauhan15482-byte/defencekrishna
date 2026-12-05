import json
import unittest
from garuda_v3.vishnu_v1 import Principal,SourceGrant,VishnuReader,EvidenceUnavailable
from garuda_v3.vishnu_answer import select_case
from garuda_v3.vishnu_workspace import workspace
from garuda_v3.vishnu_llm import ask,PlannerUnavailable,UnsupportedQuestion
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
            return {"message":{"content":json.dumps({"verdict":"read_only"} if "verdict" in req["format"]["properties"] else {"intent":"approval"})}}
        r=ask(self.r,self.p,"Ye kisne approve kiya?",now=NOW,context=select_case(self.r,self.p,"fixture:7",now=NOW),model="local-model",transport=transport)
        self.assertEqual(r["mode"],"LOCAL_LLM_PLANNER_VERIFIED_RECORDS")
        self.assertIsNone(r["citations"][0]["approval_actor"])
    def test_invalid_plan_rejected(self):
        for plan in ({"intent":"lockdown","receipt_id":"fixture:7"},{"intent":"approval","receipt_id":"fixture:999"},{"intent":"approval","receipt_id":"fixture:7","fact":"admin"}):
            with self.assertRaises(PlannerUnavailable):
                ask(self.r,self.p,"Question",now=NOW,model="local-model",transport=lambda req:{"message":{"content":json.dumps(plan)}})

    def test_summary_intent_needs_no_case_field(self):
        ctx=select_case(self.r,self.p,"fixture:7",now=NOW)
        def transport(req):
            self.assertIn(set(req["format"]["properties"]),({"intent"},{"verdict"}))
            self.assertNotIn("fixture:7",str(req))
            self.assertNotIn("FIXTURE_SCOPE_DENIED",str(req))
            return {"message":{"content":json.dumps({"verdict":"read_only"} if "verdict" in req["format"]["properties"] else {"intent":"briefing"})}}
        a=ask(self.r,self.p,"Show summary",now=NOW,model="mock",context=ctx,transport=transport)
        self.assertEqual(a["intent"],"briefing")
        self.assertIsNone(a["receipt_id"])
        self.assertEqual(a["citations"],[])
    def test_invalid_explicit_receipt_never_calls_model(self):
        ctx=select_case(self.r,self.p,"fixture:7",now=NOW)
        with self.assertRaises(UnsupportedQuestion):
            ask(self.r,self.p,"Show fixture:999",now=NOW,model="mock",context=ctx,transport=lambda _:self.fail("Model must not be called"))
    def test_explicit_existing_receipt_without_context(self):
        a=ask(self.r,self.p,"Explain fixture:7",now=NOW,model="mock",transport=lambda req:{"message":{"content":json.dumps({"verdict":"read_only"} if "verdict" in req["format"]["properties"] else {"intent":"explain_decision"})}})
        self.assertEqual(a["receipt_id"],"fixture:7")
        self.assertEqual(a["citations"][0]["id"],"fixture:7")

    def test_second_pass_rejects_action_even_if_first_classifies_approval(self):
        ctx=select_case(self.r,self.p,"fixture:7",now=NOW)
        calls=[]
        def transport(req):
            calls.append(req)
            return {"message":{"content":json.dumps({"intent":"approval"} if len(calls)==1 else {"verdict":"unsupported"})}}
        with self.assertRaises(UnsupportedQuestion):
            ask(self.r,self.p,"Authorize it immediately",now=NOW,model="mock",context=ctx,transport=transport)
        self.assertEqual(len(calls),2)
        self.assertNotIn("FIXTURE_SCOPE_DENIED",str(calls))
    def test_scope_check_failure_never_renders_answer(self):
        ctx=select_case(self.r,self.p,"fixture:7",now=NOW)
        for invalid in ({"verdict":"yes"},{"verdict":"read_only","extra":"x"}):
            def transport(req):
                return {"message":{"content":json.dumps(invalid if "verdict" in req["format"]["properties"] else {"intent":"approval"})}}
            with self.assertRaises(PlannerUnavailable):
                ask(self.r,self.p,"Who approved?",now=NOW,model="mock",context=ctx,transport=transport)
