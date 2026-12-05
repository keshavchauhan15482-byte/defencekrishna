"""Read-only Vishnu operator workspace. Host must authenticate first."""
from html import escape
from urllib.parse import urlencode
from .vishnu_v1 import LANGUAGES,EvidenceUnavailable
from .vishnu_answer import answer,select_case,INTENTS
from .vishnu_journal import FIELDS,ISSUES,REVIEW_OUTCOMES,REVIEW_REASONS

CASE_INTENTS=frozenset(("explain_decision","approval","policy_version"))
QUESTIONS={"explain_decision":"Explain this decision","approval":"Who approved this?",
    "policy_version":"Which policy version?","telemetry":"Why is risk unavailable?",
    "changes":"What changed?","briefing":"Open briefing"}
STYLE="""*{box-sizing:border-box}body{margin:0;background:#111315;color:#e8e8e8;font:16px system-ui,sans-serif;line-height:1.5}
header{padding:20px 24px;border-bottom:1px solid #404040}h1{color:#ffac65;margin:0}h2{font-size:17px}
main{display:grid;grid-template-columns:22fr 48fr 30fr;gap:12px;padding:16px;max-width:1600px;margin:auto}section,aside{min-width:0;background:#1b1e21;border:1px solid #383c40;border-radius:12px;padding:18px}
a{color:#ffb980}a:focus-visible,button:focus-visible,input:focus-visible{outline:3px solid #ffac65;outline-offset:4px}nav{display:flex;flex-wrap:wrap;gap:12px;margin:12px 0}
dl{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:8px;font-size:14px}dt{color:#b6bec6}dd{margin:0;overflow-wrap:anywhere}p,li{overflow-wrap:anywhere}
small{color:#b6bec6}.warning{border-left:3px solid #ffac65;padding:10px;background:#252322}li{margin:8px 0}input,button{font:inherit;padding:8px;max-width:100%}
@media(max-width:850px){main{grid-template-columns:1fr}dl{grid-template-columns:1fr}}"""
def esc(v):
    if v is None:return "Unavailable"
    if type(v) is bool:return "Yes" if v else "No"
    return escape(str(v),quote=True)
def link(label,**params):
    return '<a href="?'+escape(urlencode(params),quote=True)+'">'+esc(label)+'</a>'
def fields(rows):
    return "<dl>"+"".join("<dt>"+esc(k)+"</dt><dd>"+esc(v)+"</dd>" for k,v in rows)+"</dl>"
def hidden(name,value):
    return "<input type='hidden' name='"+esc(name)+"' value='"+esc(value)+"'>"
def choices(name,values):
    return "<label>"+esc(name.replace("_"," "))+" <select name='"+esc(name)+"'>"+ "".join("<option value='"+esc(v)+"'>"+esc(v)+"</option>" for v in sorted(values))+"</select></label>"
def correction_panel(record_id,view):
    if view is None:return ""
    html="<h2>Evidence corrections</h2><small>Requests and independent review only. Original evidence stays unchanged.</small>"
    shared=hidden("csrf",view["csrf"])+hidden("record_id",record_id)
    if view["can_request"]:
        html+="<form method='post' action='/corrections/request'>"+shared+hidden("request_key",view["request_key"])+hidden("evidence_digest",view["evidence_digest"])+choices("field",FIELDS)+choices("issue",ISSUES)+"<button>Request correction</button></form>"
    for item in view["history"]:
        html+="<div class='warning'>"+fields([("State",item["state"]),("Field",item["field"]),("Issue",item["issue"]),("Requested",item["requested_at"]),("Source digest",item["evidence_digest"]),("Current evidence version",item["evidence_digest"]==view["evidence_digest"])])
        if item.get("reviewer"):html+=fields([("Reviewed by",item["reviewer"]),("Review reason",item["review_reason"])])
        rk=view["review_keys"].get(item["request_key"])
        if rk:html+="<form method='post' action='/corrections/review'>"+shared+hidden("request_key",item["request_key"])+hidden("review_key",rk)+choices("outcome",REVIEW_OUTCOMES)+choices("reason",REVIEW_REASONS)+"<button>Record independent review</button></form>"
        html+="</div>"
    return html
def workspace(reader,principal,*,now,language="hinglish",intent="briefing",record_id=None,timezone_name="UTC",answer_override=None,csrf=None,proactive_view=None,correction_view=None):
    if language not in LANGUAGES or intent not in INTENTS:raise ValueError("Unsupported workspace selection")
    b=reader.briefing(principal,now=now,timezone_name=timezone_name)
    ctx=select_case(reader,principal,record_id,now=now) if record_id is not None else None
    if intent in CASE_INTENTS and ctx is None:raise EvidenceUnavailable("Select a decision first")
    a=answer(reader,principal,{"intent":intent,"receipt_id":record_id if intent in CASE_INTENTS else None},now=now,language=language,context=ctx) if answer_override is None else answer_override
    records=[reader.citation(principal,r,now=now) for r in b["receipt_ids"]]
    selected=reader.citation(principal,record_id,now=now) if ctx else None
    params={"record_id":record_id} if ctx else {}
    langnav="".join(link(label,language=k,intent=intent,**params) for k,label in (("en","English"),("hi","Hindi"),("hinglish","Hinglish")))
    case_list="".join("<li>"+link(r["lane"]+" · "+r["id"],language=language,intent="explain_decision",record_id=r["id"])+"</li>" for r in records)
    questions="".join(link(label,language=language,intent=k,**params) for k,label in QUESTIONS.items() if ctx or k not in CASE_INTENTS)
    drawer=fields([(k,selected[k]) for k in ("id","source","observed_at","lane","reason","decision","status","scope","approval_actor","policy_version","forecast_probability")]) if selected else "<p>Select a decision to see its exact source record.</p>"
    status=fields([("Visible fixture receipts",b["visible_receipt_count"]),("Receipt source fresh",b["receipt_source_fresh"]),("Last receipt source update",b["receipt_source_at"]),("Telemetry",b["telemetry_state"]),("Packet risk",b["current_risk"]),("Fixture profiles",b["pattern_profiles"]),("Candidate revisions",b["candidate_revisions"]),("Model retrained",b["model_retrained"]),("Approved patterns",b["approved_patterns"]),("Promoted models",b["promoted_models"])])
    form=""
    if csrf is not None:
        form="<form method='post' action='/'><label for='question'>Ask a read-only question</label><input id='question' name='question' maxlength='500' required><input type='hidden' name='csrf' value='"+esc(csrf)+"'><input type='hidden' name='language' value='"+esc(language)+"'><input type='hidden' name='record_id' value='"+esc(record_id or "")+"'><button>Ask Vishnu</button></form>"
    proactive_html=""
    if proactive_view is not None:
        proactive_html="<h2>Source health alert queue</h2><small>Local advisory records only; no external delivery confirmed.</small>"
        for alert in proactive_view["alerts"]:
            proactive_html+="<div class='warning'>"+fields([("Alert",alert["id"]),("Priority",alert["priority"]),("Source",alert["channel"]),("State",alert["new_state"]),("Recorded",alert["created_at"])])
            if proactive_view["ack_csrf"] is not None:
                proactive_html+="<form method='post' action='/alerts/ack'><input type='hidden' name='csrf' value='"+esc(proactive_view["ack_csrf"])+"'><input type='hidden' name='alert_id' value='"+esc(alert["id"])+"'><button>Acknowledge health alert</button></form>"
            proactive_html+="</div>"
        if not proactive_view["alerts"]:proactive_html+="<p>No visible pending health alerts.</p>"
        b_old=proactive_view["briefing"]
        proactive_html+="<h2>Historical daily briefing</h2>"
        if b_old is None:proactive_html+="<p>No stored briefing available.</p>"
        else:proactive_html+=fields([("Captured",b_old["local_time"]),("Age in seconds",b_old["snapshot_age_seconds"]),("Historical receipt count",b_old["visible_receipt_count"]),("Historical telemetry",b_old["telemetry_state"]),("Daily incident total",None)])
    return ("<!doctype html><html lang='"+("hi" if language=="hi" else "en")+"'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Vishnu AI | Record viewer</title><style>"+STYLE+"</style></head><body><header><h1>VISHNU AI</h1><small>Krishna Defence System · Read-only · "+esc(a["mode"])+"</small><nav aria-label='Language'>"+langnav+"</nav></header><main><aside aria-label='Work queue'><h2>Workspace</h2>"+fields([("Organisation",principal.tenant),("Role",principal.role),("Source scope",b["scope"]),("Snapshot",b["local_time"])])+"<h2>Decisions</h2>"+("<ul>"+case_list+"</ul>" if records else "<p>No currently verified receipts in this view.</p>")+"</aside><section aria-label='Explanation'><h2>"+esc(QUESTIONS[intent])+"</h2><p class='warning'>"+esc(a["text"])+"</p>"+form+"<nav aria-label='Read-only questions'>"+questions+"</nav><h2>Source health and changes</h2>"+status+proactive_html+"<small>At most 12 synthetic fixture receipts in the previous 30 minutes. Not a daily incident total.</small></section><aside aria-label='Evidence drawer'><h2>Evidence</h2>"+drawer+correction_panel(record_id,correction_view)+"<p><small>No execution or model promotion controls.</small></p></aside></main></body></html>")
