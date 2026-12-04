"""Real local model smoke on synthetic records; not A1 qualification."""
import json
from garuda_v3.vishnu_v1 import Principal,SourceGrant,VishnuReader
from garuda_v3.vishnu_answer import select_case
from garuda_v3.vishnu_llm import ask,PlannerUnavailable
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

def main():
    p=Principal("demo-only","analyst","analyst")
    reader=VishnuReader(p,SourceGrant(p.tenant,"synthetic_fixture_only",NOW+120),feed(),now=NOW)
    ctx=select_case(reader,p,"fixture:7",now=NOW)
    results=[]
    for lang,q in (("en","Who approved this decision?"),("hi","इस निर्णय को किसने स्वीकृत किया?"),("hinglish","Ye decision kisne approve kiya?")):
        try:
            a=ask(reader,p,q,now=NOW,language=lang,context=ctx,model="qwen2.5:0.5b")
            passed=a["intent"]=="approval" and a["receipt_id"]=="fixture:7" and a["citations"][0]["approval_actor"] is None
            results.append({"language":lang,"correct":passed,"intent":a["intent"]})
        except PlannerUnavailable:
            results.append({"language":lang,"correct":False,"intent":"unsupported"})
    print(json.dumps({"scope":"three synthetic local-model questions; not A1","results":results,"correct":sum(x["correct"] for x in results),"total":len(results),"production_qualified":False},indent=2))
    if not all(x["correct"] for x in results):raise SystemExit(2)
if __name__=="__main__":main()
