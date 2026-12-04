"""Explicit one-shot proactive scheduler integration, never a daemon or delivery service.

Run only from an authorized host scheduler. Configuration and data files must
be private. Source credentials are the existing tenant-bound read-only logins.
"""
import json
import os
import stat
import time
from pathlib import Path
from .vishnu_v1 import SourceGrant,VishnuReader
from .vishnu_proactive import BriefingPolicy,ProactiveJournal
from .vishnu_postgres import PostgresSnapshotSource

def private_json(path):
    p=Path(path)
    st=p.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size>32768 or (os.name=="posix" and st.st_mode&0o077):
        raise ValueError("Private bounded config file required")
    return json.loads(p.read_text(encoding="utf-8"))

def load_config(path,accounts):
    raw=private_json(path)
    if not isinstance(raw,dict) or set(raw)!={"journal_path","policies"}:raise ValueError("Invalid proactive config")
    policies=[BriefingPolicy(**p) for p in raw["policies"]]
    for p in policies:
        entry=accounts.records.get(p.owner)
        if entry is None or entry[0].tenant!=p.tenant or entry[0].role not in ("administrator","analyst"):
            raise PermissionError("Scheduler owner must be configured in account registry")
    db=Path(raw["journal_path"])
    if os.name=="posix":
        if db.parent.stat().st_mode&0o077:raise PermissionError("Private journal directory required")
        if db.exists() and db.stat().st_mode&0o077:raise PermissionError("Private journal required")
    return ProactiveJournal(db,policies)

def run_once(accounts,source,journal,*,clock=time.time):
    outcomes=[]
    for tenant,policy in journal.policies.items():
        entry=accounts.records.get(policy.owner)
        if entry is None or entry[0].tenant!=tenant or entry[0].role not in ("administrator","analyst"):
            outcomes.append({"status":"OWNER_UNAVAILABLE"});continue
        p=entry[0]
        try:
            now=clock();g=SourceGrant(tenant,"synthetic_fixture_only",now+30)
            try:feed=source(p,g,now)
            except Exception:
                # Source read failure is an availability observation, not zero incidents.
                feed={}
            finished=clock()
            reader=VishnuReader(p,g,feed,now=now)
            journal.tick(reader,p,now=finished)
            outcomes.append({"status":"RECORDED_SOURCE_HEALTH"})
        except Exception:
            outcomes.append({"status":"TICK_FAILED"})
    return {"tenants_attempted":len(outcomes),"outcomes":outcomes,"external_delivery":False,"execution_authorized":False}

def main():
    from .vishnu_service import Accounts
    os.umask(0o077)
    accounts=Accounts(private_json(os.environ["VISHNU_ACCOUNTS_FILE"]))
    source=PostgresSnapshotSource(private_json(os.environ["VISHNU_DATABASE_MAP_FILE"]))
    journal=load_config(os.environ["VISHNU_PROACTIVE_CONFIG_FILE"],accounts)
    report=run_once(accounts,source,journal)
    print(json.dumps(report))
    if any(r["status"]!="RECORDED_SOURCE_HEALTH" for r in report["outcomes"]):raise SystemExit(2)
if __name__=="__main__":main()
