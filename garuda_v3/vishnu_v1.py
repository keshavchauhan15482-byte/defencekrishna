"""Vishnu V1 read-only evidence foundation (not a conversational LLM).

Construct server-side from an already authenticated principal and a separately
authorized source scope. Never construct principals from chat text or request
JSON. The existing fixture feed is single-organization and synthetic; this
adapter does not grant multi-tenant access or expose a public route.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import math
import re
from types import MappingProxyType
from zoneinfo import ZoneInfo

ROLES=frozenset(("administrator","analyst","reviewer","auditor"))
LANGUAGES=frozenset(("en","hi","hinglish"))
LANES=frozenset(("ARJUNA","KRISHNA","SUDARSHAN"))
REASONS={
    "ARJUNA":frozenset(("DEMO_DDOS_BURST","DEMO_PORT_SCAN","DEMO_SYN_FLOOD","SQLI_SIGNATURE","XSS_SIGNATURE","TRAVERSAL_SIGNATURE","COMMAND_SIGNATURE","HISTORICAL_DANGER_PATTERN","UNSPECIFIED_RULE")),
    "KRISHNA":frozenset(("DEMO_C2_BEACON","DEMO_DNS_TUNNEL","STRUCTURAL_ANOMALY_REVIEW","HISTORICAL_STRUCTURE_REVIEW","UNSPECIFIED_RULE")),
    "SUDARSHAN":frozenset(("DEMO_EXFIL_SPIKE","DEMO_LATERAL_SMB","FIXTURE_SCOPE_DENIED","UNSPECIFIED_RULE")),
}

def epoch(value):
    return type(value) in (int,float) and math.isfinite(value) and value>0

def utc(value):
    return datetime.fromtimestamp(value,timezone.utc).isoformat()

@dataclass(frozen=True)
class Principal:
    tenant: str
    actor: str
    role: str

@dataclass(frozen=True)
class SourceGrant:
    tenant: str
    scope: str
    expires_at: float

@dataclass(frozen=True)
class Evidence:
    id: str
    tenant: str
    source: str
    observed_at: float
    lane: str
    reason: str
    decision: str="DENY"
    status: int=403
    scope: str="synthetic_fixture_only"

class EvidenceUnavailable(Exception):
    pass

class VishnuReader:
    """One tenant-bound, immutable, short-lived view; no execution methods."""
    def __init__(self,principal,grant,feed,*,now):
        if not isinstance(principal,Principal) or not isinstance(grant,SourceGrant):
            raise PermissionError("Trusted principal and source grant required")
        if (not principal.tenant or not principal.actor or principal.role not in ROLES
                or grant.tenant!=principal.tenant or grant.scope!="synthetic_fixture_only"
                or not epoch(now) or not epoch(grant.expires_at) or grant.expires_at<=now):
            raise PermissionError("Source access denied")
        self._principal,self._grant=principal,grant
        self._as_of=now
        self._records=MappingProxyType({})
        self._source_at=None
        self._telemetry="UNAVAILABLE"
        self._forecast_expires=None
        self._pattern=None
        if not isinstance(feed,dict):return
        self._read_receipts(feed.get("fixture_receipts"))
        self._read_telemetry(feed)
        self._read_patterns(feed.get("pattern_memory"))

    def _read_receipts(self,receipt):
        if not isinstance(receipt,dict):return
        at=receipt.get("observed_at")
        rows=receipt.get("events")
        if (receipt.get("source")!="server_recorded_fixture_denials"
            or receipt.get("scope")!="synthetic_fixture_only"
            or receipt.get("automatic_containment") is not False
            or not epoch(at) or abs(at-self._as_of)>=60
            or not isinstance(rows,list) or len(rows)>12):return
        out={}
        for r in rows:
            if not isinstance(r,dict):return
            n,t,lane,reason=(r.get(k) for k in ("id","observed_at","lane","reason"))
            if (type(n) is not int or not 1<=n<=9007199254740991 or
                not epoch(t) or not at-1800<=t<=at or
                not isinstance(lane,str) or lane not in LANES or
                not isinstance(reason,str) or reason not in REASONS[lane] or
                r.get("decision")!="DENY" or r.get("status")!=403 or
                "event_prediction_probability" not in r or r["event_prediction_probability"] is not None):return
            key=f"fixture:{n}"
            if key in out:return
            out[key]=Evidence(key,self._principal.tenant,receipt["source"],t,lane,reason)
        self._records=MappingProxyType(out)
        self._source_at=at

    def _read_telemetry(self,feed):
        # Do not infer a live risk score from HTTP activity or fixture counts.
        events=feed.get("events")
        e=events[-1] if isinstance(events,list) and events and isinstance(events[-1],dict) else {}
        cutoff=e.get("cutoff_epoch_seconds")
        sensor=feed.get("sensor_status")
        sensor_state=sensor.get("state") if isinstance(sensor,dict) else None
        traj=e.get("trajectory")
        valid=(isinstance(traj,list) and len(traj)==4 and all(isinstance(p,dict) for p in traj)
               and any(all(p.get("horizon_seconds")==step*(i+1) and
                   type(p.get("malicious_flow_probability")) in (float,int) and
                   math.isfinite(p["malicious_flow_probability"]) and
                   0<=p["malicious_flow_probability"]<=1 for i,p in enumerate(traj)) for step in (10,60)))
        if (feed.get("gap") is False and feed.get("state")=="near_live" and
            sensor_state in ("capturing","processing") and e.get("supported") is True and
            epoch(cutoff) and cutoff<=self._as_of and valid and
            self._as_of<cutoff+traj[-1]["horizon_seconds"]):
            self._telemetry="SUPPORTED_SHADOW_OBSERVATION"
            self._forecast_expires=cutoff+traj[-1]["horizon_seconds"]
        else:self._telemetry="MISSING_STALE_OR_UNSUPPORTED"

    def _read_patterns(self,p):
        if not isinstance(p,dict):return
        at=p.get("observed_at")
        if (p.get("source")!="authenticated_fixture_pattern_memory_v1" or
            p.get("scope")!="synthetic_fixture_only" or p.get("model_retrained") is not False or
            p.get("automatic_containment") is not False or not epoch(at) or abs(at-self._as_of)>=60):return
        n,rev=p.get("patterns_saved"),p.get("candidate_revisions")
        if type(n) is int and 0<=n<=256 and type(rev) is int and 0<=rev<=3*n:
            self._pattern=(n,rev,at)

    def _check(self,principal,now):
        # Recheck current authenticated identity and freshness at every citation.
        if principal!=self._principal or not epoch(now) or now<self._as_of or now>=self._grant.expires_at:
            raise PermissionError("Scope or authority changed")
        if now-self._as_of>=60:raise EvidenceUnavailable("Refresh source snapshot")

    def citation(self,principal,record_id,*,now):
        self._check(principal,now)
        if self._source_at is None or now-self._source_at>=60:
            raise EvidenceUnavailable("Refresh receipt source")
        if not isinstance(record_id,str) or record_id not in self._records:raise EvidenceUnavailable("Record unavailable in current scoped view")
        e=self._records[record_id]
        return {"id":e.id,"source":e.source,"observed_at":utc(e.observed_at),
            "lane":e.lane,"reason":e.reason,"decision":e.decision,"status":e.status,
            "scope":e.scope,"approval_actor":None,"policy_version":None,
            "forecast_probability":None,"automatic_containment":False}

    def briefing(self,principal,*,now,timezone_name="UTC"):
        self._check(principal,now)
        tz=ZoneInfo(timezone_name)
        receipts_fresh=self._source_at is not None and now-self._source_at<60
        pattern_fresh=self._pattern is not None and now-self._pattern[2]<60
        telemetry=self._telemetry
        if self._forecast_expires is not None and now>=self._forecast_expires:
            telemetry="MISSING_STALE_OR_UNSUPPORTED"
        return {"mode":"RECORD_VIEWER_NO_LLM","as_of":utc(self._as_of),
            "local_time":datetime.fromtimestamp(self._as_of,tz).isoformat(),
            "scope":"synthetic_fixture_only","receipt_window_seconds":1800,"receipt_limit":12,
            "visible_receipt_count":len(self._records) if receipts_fresh else None,
            "receipt_source_at":utc(self._source_at) if self._source_at is not None else None,
            "receipt_source_fresh":receipts_fresh,
            "receipt_ids":list(self._records) if receipts_fresh else [],"daily_total":None,
            "telemetry_state":telemetry,"current_risk":None,
            "pattern_profiles":self._pattern[0] if pattern_fresh else None,
            "candidate_revisions":self._pattern[1] if pattern_fresh else None,
            "pattern_source_at":utc(self._pattern[2]) if pattern_fresh else None,
            "pattern_source_fresh":pattern_fresh,"pattern_scope":"synthetic_fixture_only","model_retrained":False if pattern_fresh else None,
            "approved_patterns":None,"promoted_models":None,"automatic_containment":False}

    def explain(self,principal,record_id,*,now,language="hinglish"):
        if language not in LANGUAGES:raise ValueError("Unsupported language")
        e=self.citation(principal,record_id,now=now)
        prefix={"en":f"{e['lane']} recorded a synthetic fixture denial.",
                "hi":f"{e['lane']} ने परीक्षण रिकॉर्ड को अस्वीकार किया।",
                "hinglish":f"{e['lane']} ne synthetic fixture ko deny kiya."}[language]
        suffix={"en":"Approval actor and policy version are unavailable. This is not a live attack prediction.",
                "hi":"अनुमोदक और नीति संस्करण उपलब्ध नहीं हैं। यह लाइव हमले का पूर्वानुमान नहीं है।",
                "hinglish":"Approval kisne diya aur policy version verify nahi hain. Ye live attack prediction nahi hai."}[language]
        return {"mode":"RECORD_VIEWER_NO_LLM","language":language,
            "text":f"{prefix} HTTP {e['status']}; {e['reason']}. {suffix}",
            "citations":[e],"execution_authorized":False}

def policy_verdict(principal,action,*,grant,now):
    """Read-only L0 gate, independent of language generation. No side effects."""
    if (not isinstance(principal,Principal) or not isinstance(grant,SourceGrant) or
        not principal.tenant or not principal.actor or principal.role not in ROLES or
        principal.tenant!=grant.tenant or grant.scope!="synthetic_fixture_only" or
        not epoch(now) or not epoch(grant.expires_at) or now>=grant.expires_at):
        return {"verdict":"DENY","reason":"invalid_scope_or_expired","execution_authorized":False}
    if action in ("read_briefing","read_receipt"):
        return {"verdict":"ALLOW_READ","reason":"L0_read_only","execution_authorized":False}
    return {"verdict":"DENY","reason":"V1_read_only","execution_authorized":False}
