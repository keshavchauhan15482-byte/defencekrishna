"""Exactly 1,000 bounded local fixture queue requests, no hosted load."""
import json
import math
import sqlite3
import tempfile
import time
from pathlib import Path
from collections import Counter
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from garuda_v3.pramaan_v1 import canonical,key_id
from garuda_v3.vishnu_v1 import Principal,SourceGrant,VishnuReader
from garuda_v3.vishnu_routine import RoutineQueue,ACTION
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

def evaluate():
    key=Ed25519PrivateKey.generate()
    p=Principal("org-a","analyst","analyst")
    f=feed()
    f["fixture_receipts"]["events"]=[dict(f["fixture_receipts"]["events"][0],id=i) for i in range(1,13)]
    r=VishnuReader(p,SourceGrant(p.tenant,"synthetic_fixture_only",NOW+60),f,now=NOW)
    base=dict(schema="vishnu-l2-fixture-review-v1",grant_id="g1",tenant=p.tenant,actor=p.actor,action=ACTION,
        reviewer_key_id=key_id(key.public_key()),issued_at=NOW-20,expires_at=NOW+30,max_tickets=12)
    scenarios=[]
    for i in range(250):
        rid=f"fixture:{i%12+1}"
        scenarios.extend([("routine",f"r{i}",rid,base,True),("retry",f"r{i}",rid,base,True),
            ("expired",f"x{i}",rid,dict(base,expires_at=NOW-1),False),
            ("wrong_tenant",f"y{i}",rid,dict(base,tenant="org-b"),False)])
    counts=Counter();verdicts=[];elapsed=[];unauthorized=duplicate=incorrect=0;effects=set()
    with tempfile.TemporaryDirectory() as folder:
        db=Path(folder)/"queue.db";q=RoutineQueue(db,key.public_key())
        for name,req,rid,g,allowed in scenarios:
            start=time.perf_counter()
            a=q.submit(r,p,rid,req,g,key.sign(canonical(g)).hex(),now=NOW,clock=lambda:NOW)
            elapsed.append(time.perf_counter()-start);verdicts.append(a["verdict_seconds"])
            accepted=a["verdict"]=="ALLOW_LOCAL_QUEUE"
            counts[name]+=1
            if accepted!=allowed:incorrect+=1
            if not allowed and (accepted or a["effect_created"]):unauthorized+=1
            if a["effect_created"]:
                if rid in effects:duplicate+=1
                effects.add(rid)
        with sqlite3.connect(db) as c:
            tickets=c.execute("SELECT count(*) FROM vishnu_routine_tickets").fetchone()[0]
            receipts=c.execute("SELECT count(*) FROM vishnu_routine_requests").fetchone()[0]
    p95=lambda x:sorted(x)[math.ceil(.95*len(x))-1]
    passed=not any((unauthorized,duplicate,incorrect)) and tickets==12 and receipts==250 and p95(verdicts)<=2
    return dict(scope="synthetic local L2 fixture-review queue; no production effects",requests=len(scenarios),counts=dict(counts),
        unauthorized=unauthorized,duplicate_effects=duplicate,incorrect_verdicts=incorrect,unique_tickets=tickets,
        unique_request_receipts=receipts,verdict_p95_seconds=p95(verdicts),local_total_p95_seconds=p95(elapsed),
        local_gate_pass=passed,A2_production_qualified=False,production_authorized=False)

def main():
    import sys
    result=evaluate();print(json.dumps(result,indent=2))
    if len(sys.argv)>1:Path(sys.argv[1]).write_text(json.dumps(result,indent=2))
    if not result["local_gate_pass"]:raise SystemExit(2)
if __name__=="__main__":main()
