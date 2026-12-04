"""Local proactive source-health and daily briefing journal.

Call tick from an authorized scheduler with a fresh scoped reader. This module
does not schedule jobs, send messages, infer real incidents, or grant authority.
All alerts refer to source health, not attack prediction. SQLite rehearsal only.
"""
import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo
from .vishnu_v1 import epoch,utc
from .vishnu_postgres import IDENT

@dataclass(frozen=True)
class BriefingPolicy:
    tenant: str
    owner: str
    timezone_name: str="Asia/Kolkata"
    briefing_hour: int=9
    quiet_start: int=22
    quiet_end: int=7

    def __post_init__(self):
        if any(not isinstance(s,str) or not IDENT.fullmatch(s) for s in (self.tenant,self.owner)):
            raise ValueError("Explicit tenant and owner required")
        if any(type(h) is not int or not 0<=h<=23 for h in (self.briefing_hour,self.quiet_start,self.quiet_end)):
            raise ValueError("Invalid local hour")
        ZoneInfo(self.timezone_name)

    def quiet(self,now):
        h=datetime.fromtimestamp(now,ZoneInfo(self.timezone_name)).hour
        a,b=self.quiet_start,self.quiet_end
        return a<=h<b if a<=b else h>=a or h<b

class ProactiveJournal:
    def __init__(self,path,policies):
        self.path=str(path)
        self.policies={}
        for p in policies:
            if not isinstance(p,BriefingPolicy) or p.tenant in self.policies:
                raise ValueError("Unique tenant policies required")
            self.policies[p.tenant]=p
        if not 1<=len(self.policies)<=32:raise ValueError("Bounded policy map required")
        with closing(self._connect()) as c,c:
            c.execute("""CREATE TABLE IF NOT EXISTS vishnu_health_state(
              tenant TEXT NOT NULL, channel TEXT NOT NULL, state TEXT NOT NULL,
              last_at REAL NOT NULL, PRIMARY KEY(tenant,channel))""")
            c.execute("""CREATE TABLE IF NOT EXISTS vishnu_health_alerts(
              id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL,
              channel TEXT NOT NULL, previous_state TEXT, new_state TEXT NOT NULL,
              priority TEXT NOT NULL, owner TEXT NOT NULL, created_at REAL NOT NULL,
              acknowledged_at REAL, acknowledged_by TEXT)""")
            c.execute("""CREATE TABLE IF NOT EXISTS vishnu_daily_briefs(
              tenant TEXT NOT NULL, local_day TEXT NOT NULL, captured_at REAL NOT NULL,
              payload TEXT NOT NULL, PRIMARY KEY(tenant,local_day))""")
    def _connect(self):
        c=sqlite3.connect(self.path,timeout=5)
        c.row_factory=sqlite3.Row
        return c
    def _scope(self,reader,p,now):
        if not epoch(now):raise ValueError("Invalid time")
        b=reader.briefing(p,now=now)
        policy=self.policies.get(p.tenant)
        if policy is None:raise PermissionError("No configured briefing policy")
        return policy,b
    def tick(self,reader,p,*,now):
        policy,b=self._scope(reader,p,now)
        if p.role not in ("administrator","analyst") or p.actor!=policy.owner:
            raise PermissionError("Configured scheduler owner required")
        local=datetime.fromtimestamp(now,ZoneInfo(policy.timezone_name))
        states={"telemetry":b["telemetry_state"],
                "receipts":"AVAILABLE" if b["receipt_source_fresh"] else "UNAVAILABLE",
                "patterns":"AVAILABLE" if b["pattern_source_fresh"] else "UNAVAILABLE"}
        with closing(self._connect()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            for channel,state in states.items():
                prev=c.execute("SELECT state,last_at FROM vishnu_health_state WHERE tenant=? AND channel=?",(p.tenant,channel)).fetchone()
                if prev and now<prev["last_at"]:raise ValueError("Out-of-order observation")
                healthy=state in ("AVAILABLE","SUPPORTED_SHADOW_OBSERVATION")
                changed=(prev is not None and prev["state"]!=state) or (prev is None and not healthy)
                if prev and now==prev["last_at"] and changed:raise ValueError("Conflicting observation at same time")
                if changed:
                    priority="HIGH" if channel=="telemetry" and not healthy else "ROUTINE"
                    c.execute("""INSERT INTO vishnu_health_alerts(tenant,channel,previous_state,new_state,priority,owner,created_at)
                        VALUES(?,?,?,?,?,?,?)""",(p.tenant,channel,prev["state"] if prev else None,state,priority,policy.owner,now))
                c.execute("""INSERT INTO vishnu_health_state VALUES(?,?,?,?)
                    ON CONFLICT(tenant,channel) DO UPDATE SET state=excluded.state,last_at=excluded.last_at""",
                    (p.tenant,channel,state,now))
            if local.hour>=policy.briefing_hour:
                # Counts are snapshot counts, never fabricated daily totals.
                keys=("as_of","scope","receipt_source_at","visible_receipt_count","receipt_window_seconds",
                    "receipt_limit","telemetry_state","current_risk","pattern_source_at","pattern_profiles",
                    "candidate_revisions","model_retrained","approved_patterns","promoted_models","daily_total")
                payload={k:b[k] for k in keys}
                payload.update(local_time=local.isoformat(),kind="DAILY_SNAPSHOT_BRIEFING",execution_authorized=False)
                c.execute("INSERT OR IGNORE INTO vishnu_daily_briefs VALUES(?,?,?,?)",
                    (p.tenant,local.date().isoformat(),now,json.dumps(payload,allow_nan=False,sort_keys=True)))
            c.execute("DELETE FROM vishnu_daily_briefs WHERE tenant=? AND captured_at<?",(p.tenant,now-7*86400))
            # Preserve unresolved high priority records; age routine/acknowledged records.
            c.execute("""DELETE FROM vishnu_health_alerts WHERE tenant=? AND created_at<?
                AND (priority='ROUTINE' OR acknowledged_at IS NOT NULL)""",(p.tenant,now-30*86400))
        return self.pending(reader,p,now=now)
    def pending(self,reader,p,*,now):
        policy,_=self._scope(reader,p,now)
        with closing(self._connect()) as c:
            rows=c.execute("""SELECT id,channel,previous_state,new_state,priority,owner,created_at
                FROM vishnu_health_alerts WHERE tenant=? AND acknowledged_at IS NULL
                AND created_at<=? AND (?=0 OR priority='HIGH') ORDER BY
                CASE priority WHEN 'HIGH' THEN 0 ELSE 1 END, id LIMIT 50""",
                (p.tenant,now,int(policy.quiet(now)))).fetchall()
        return [dict(r,created_at=utc(r["created_at"]),kind="SOURCE_HEALTH_ONLY",
                     delivery_confirmed=False,execution_authorized=False) for r in rows]
    def acknowledge(self,reader,p,alert_id,*,now):
        policy,_=self._scope(reader,p,now)
        if p.role not in ("administrator","analyst") or p.actor!=policy.owner:
            raise PermissionError("Configured owner required")
        if type(alert_id) is not int or alert_id<=0:raise ValueError("Invalid alert")
        with closing(self._connect()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            r=c.execute("SELECT * FROM vishnu_health_alerts WHERE tenant=? AND id=?",(p.tenant,alert_id)).fetchone()
            if r is None or r["owner"]!=p.actor or now<r["created_at"]:raise PermissionError("Alert unavailable")
            if r["acknowledged_at"] is None:
                c.execute("UPDATE vishnu_health_alerts SET acknowledged_at=?,acknowledged_by=? WHERE tenant=? AND id=?",
                    (now,p.actor,p.tenant,alert_id))
        return {"id":alert_id,"acknowledged":True,"execution_authorized":False}
    def latest_briefing(self,reader,p,*,now):
        self._scope(reader,p,now)
        with closing(self._connect()) as c:
            r=c.execute("""SELECT payload,captured_at FROM vishnu_daily_briefs
                WHERE tenant=? AND captured_at<=? AND captured_at>=?
                ORDER BY captured_at DESC LIMIT 1""",(p.tenant,now,now-7*86400)).fetchone()
        if r is None:return None
        return dict(json.loads(r["payload"]),historical_snapshot=True,
                    snapshot_age_seconds=now-r["captured_at"],current_risk=None)
