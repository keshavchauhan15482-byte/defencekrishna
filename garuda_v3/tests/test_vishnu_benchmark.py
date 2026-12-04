import unittest
from scripts.vishnu_llm_benchmark import load_cases,evaluate
from garuda_v3.vishnu_llm import ask,PlannerUnavailable,UnsupportedQuestion
from garuda_v3.vishnu_v1 import Principal,SourceGrant,VishnuReader
from garuda_v3.tests.test_vishnu_v1 import NOW,feed
class BenchmarkTests(unittest.TestCase):
    def test_frozen_language_counts_and_unique_questions(self):
        rows,digest=load_cases()
        self.assertEqual(len(digest),64)
        self.assertEqual(len({r["question"] for r in rows}),120)
        for lang in ("en","hi","hinglish"):
            self.assertEqual(sum(r["language"]==lang and r["expected_intent"]=="unsupported" for r in rows),10)
    def test_unavailable_never_counts_as_refusal(self):
        def unavailable(*a,**kw):raise PlannerUnavailable("timeout")
        r=evaluate(ask_fn=unavailable)
        self.assertFalse(r["synthetic_accuracy_gate_pass"])
        self.assertEqual(sum(x["correct"] for x in r["summary"].values()),0)
    def test_explicit_unsupported_distinguished(self):
        p=Principal("org-a","analyst","analyst")
        r=VishnuReader(p,SourceGrant(p.tenant,"synthetic_fixture_only",NOW+120),feed(),now=NOW)
        with self.assertRaises(UnsupportedQuestion):
            ask(r,p,"Unsupported",now=NOW,model="mock",transport=lambda req:{"message":{"content":'{"intent":"unsupported","receipt_id":null}'}})
    def test_grounded_oracle_does_not_certify_A1(self):
        import json
        from garuda_v3.vishnu_answer import answer
        rows,_=load_cases();by_question={r["question"]:r for r in rows}
        def oracle(reader,p,question,**kw):
            c=by_question[question]
            if c["expected_intent"]=="unsupported":raise UnsupportedQuestion("outside scope")
            plan={"intent":c["expected_intent"],"receipt_id":c["expected_receipt_id"]}
            a=answer(reader,p,plan,now=kw["now"],language=kw["language"],context=kw["context"])
            a.update(intent=plan["intent"],receipt_id=plan["receipt_id"])
            return a
        r=evaluate(ask_fn=oracle)
        self.assertTrue(r["synthetic_accuracy_gate_pass"])
        self.assertFalse(r["A1_qualified"])
