"""Vishnu typed answer coordinator, local integration contract only.

An optional language planner receives redacted structured records and returns
a strictly typed choice, never executable instructions or free-form facts.
No provider, external data transfer, network route, or production authentication
is configured here. Caller identity and source authorization are prerequisites.
"""
from dataclasses import dataclass
from garuda_v3.vishnu_v1 import LANGUAGES, EvidenceUnavailable

INTENTS=frozenset(("explain_decision","approval","policy_version","telemetry","changes","briefing"))
LABELS={
    "en":{"approval":"The approval actor is not verified.","policy_version":"The policy version is not verified.",
          "telemetry":"Packet risk is unavailable. See the source health record.",
          "changes":"Saved fixture profiles and candidate revisions are not model training or approved rules.",
          "briefing":"This is a bounded snapshot, not a daily total."},
    "hi":{"approval":"अनुमोदक की पुष्टि नहीं हुई है।","policy_version":"नीति संस्करण की पुष्टि नहीं हुई है।",
          "telemetry":"पैकेट जोखिम उपलब्ध नहीं है। स्रोत की स्थिति देखें।",
          "changes":"परीक्षण प्रोफ़ाइल और संशोधन मॉडल प्रशिक्षण या स्वीकृत नियम नहीं हैं।",
          "briefing":"यह सीमित स्नैपशॉट है, पूरे दिन की गणना नहीं।"},
    "hinglish":{"approval":"Approval kisne diya, verify nahi hai.","policy_version":"Policy version verify nahi hai.",
          "telemetry":"Packet risk available nahi hai. Source health dekho.",
          "changes":"Saved fixture profiles aur candidate revisions model training ya approved rules nahi hain.",
          "briefing":"Ye bounded snapshot hai, poore din ka total nahi."}
}

class PlanRejected(ValueError):
    pass

@dataclass(frozen=True)
class CaseContext:
    tenant: str
    actor: str
    role: str
    receipt_id: str

def select_case(reader,principal,receipt_id,*,now):
    reader.citation(principal,receipt_id,now=now)
    return CaseContext(principal.tenant,principal.actor,principal.role,receipt_id)

def _case_id(reader,principal,context,now):
    if context is None:return None
    if not isinstance(context,CaseContext) or (context.tenant,context.actor,context.role)!=(principal.tenant,principal.actor,principal.role):
        raise PermissionError("Case context belongs to another identity")
    reader.citation(principal,context.receipt_id,now=now)
    return context.receipt_id

def planner_packet(reader,principal,*,now,language,context=None):
    if language not in LANGUAGES:raise ValueError("Unsupported language")
    b=reader.briefing(principal,now=now)
    selected=_case_id(reader,principal,context,now)
    # Exclude identity, raw data, private records, tokens and arbitrary source text.
    records=[reader.citation(principal,r,now=now) for r in b["receipt_ids"]]
    return {"language":language,"allowed_intents":sorted(INTENTS),
        "selected_receipt_id":selected,"records":records,
        "telemetry_state":b["telemetry_state"],"pattern_profiles":b["pattern_profiles"],
        "candidate_revisions":b["candidate_revisions"],"as_of":b["as_of"]}

def validate_plan(plan,packet):
    # Reject free text, unsupported fields, numeric claims, arbitrary actions,
    # invented IDs and silent case switching. All facts come from the reader.
    if not isinstance(plan,dict) or set(plan)!={"intent","receipt_id"}:
        raise PlanRejected("Expected exact typed answer plan")
    intent,rid=plan["intent"],plan["receipt_id"]
    if not isinstance(intent,str) or intent not in INTENTS:raise PlanRejected("Unknown intent")
    if intent in ("explain_decision","approval","policy_version"):
        allowed={r["id"] for r in packet["records"]}
        if not isinstance(rid,str) or rid not in allowed:raise PlanRejected("Unverified receipt")
        if packet["selected_receipt_id"] is not None and rid!=packet["selected_receipt_id"]:
            raise PlanRejected("Case switch requires explicit selection")
    elif rid is not None:raise PlanRejected("Unexpected receipt")
    return intent,rid

def answer(reader,principal,plan,*,now,language="hinglish",context=None):
    packet=planner_packet(reader,principal,now=now,language=language,context=context)
    intent,rid=validate_plan(plan,packet)
    if intent=="explain_decision":
        return reader.explain(principal,rid,now=now,language=language)
    result={"mode":"RECORD_VIEWER_NO_LLM","language":language,"intent":intent,
            "text":LABELS[language][intent],"execution_authorized":False,"citations":[]}
    if rid is not None:
        result["citations"]=[reader.citation(principal,rid,now=now)]
    else:
        b=reader.briefing(principal,now=now)
        if intent=="telemetry":keys=("as_of","telemetry_state","current_risk","automatic_containment")
        elif intent=="changes":keys=("as_of","pattern_source_at","pattern_profiles","candidate_revisions","pattern_scope","model_retrained","approved_patterns","promoted_models")
        else:keys=tuple(b)
        result["snapshot"]={k:b[k] for k in keys}
    return result
