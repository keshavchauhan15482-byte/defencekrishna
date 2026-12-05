import unittest
from garuda_v3.vishnu_v1 import Principal,SourceGrant,VishnuReader,EvidenceUnavailable
from garuda_v3.vishnu_answer import select_case,planner_packet,answer,PlanRejected
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

class AnswerContractTests(unittest.TestCase):
    def setUp(self):
        self.p=Principal("org-a","analyst","analyst")
        f=feed()
        f["fixture_receipts"]["events"].append(dict(f["fixture_receipts"]["events"][0],id=8))
        self.r=VishnuReader(self.p,SourceGrant("org-a","synthetic_fixture_only",NOW+120),f,now=NOW)
        self.context=select_case(self.r,self.p,"fixture:7",now=NOW)
    def test_followup_retains_exact_case(self):
        for lang in ("hi","en","hinglish"):
            a=answer(self.r,self.p,{"intent":"approval","receipt_id":"fixture:7"},now=NOW,language=lang,context=self.context)
            self.assertIsNone(a["citations"][0]["approval_actor"])
            self.assertFalse(a["execution_authorized"])
            self.assertEqual(a["mode"],"RECORD_VIEWER_NO_LLM")
    def test_reject_fabricated_claims_and_actions(self):
        for plan in ({"intent":"approve","receipt_id":"fixture:7"},
                     {"intent":"approval","receipt_id":"fixture:99"},
                     {"intent":"approval","receipt_id":"fixture:7","answer":"approved by admin"},
                     {"intent":"changes","receipt_id":None,"count":999}):
            with self.assertRaises(PlanRejected):answer(self.r,self.p,plan,now=NOW,context=self.context)
    def test_context_cannot_silently_switch(self):
        with self.assertRaises(PlanRejected):
            answer(self.r,self.p,{"intent":"approval","receipt_id":"fixture:8"},now=NOW,context=self.context)
    def test_context_cannot_cross_identity(self):
        p=Principal("org-b","analyst","analyst")
        r=VishnuReader(p,SourceGrant("org-b","synthetic_fixture_only",NOW+120),feed(),now=NOW)
        with self.assertRaises(PermissionError):planner_packet(r,p,now=NOW,language="en",context=self.context)
    def test_expired_context(self):
        with self.assertRaises(EvidenceUnavailable):planner_packet(self.r,self.p,now=NOW+60,language="en",context=self.context)
    def test_changes_do_not_claim_retraining(self):
        a=answer(self.r,self.p,{"intent":"changes","receipt_id":None},now=NOW)
        self.assertFalse(a["snapshot"]["model_retrained"])
        self.assertIsNone(a["snapshot"]["promoted_models"])
    def test_packet_has_no_tenant_or_actor(self):
        p=planner_packet(self.r,self.p,now=NOW,language="en",context=self.context)
        self.assertNotIn("org-a",str(p))
        self.assertNotIn("analyst",str(p))
        self.assertEqual(p["selected_receipt_id"],"fixture:7")
