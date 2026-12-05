"""Authenticated local-only Vishnu workspace; no enforcement or deployment route.

Basic authentication is permitted ONLY on loopback development transport.
A future HTTPS host needs independent auth, rate limits and session review.
The server owns all identities and grants; request fields cannot choose them.
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path
from urllib.parse import parse_qs,urlencode
from wsgiref.simple_server import make_server
from .vishnu_v1 import Principal,SourceGrant,VishnuReader,EvidenceUnavailable,LANGUAGES,ROLES
from .vishnu_answer import select_case,INTENTS,answer
from .vishnu_workspace import workspace
from .vishnu_llm import ask,PlannerUnavailable
from .vishnu_postgres import PostgresSnapshotSource,checked_scope,IDENT
from .vishnu_proactive import ProactiveJournal,BriefingPolicy
from .vishnu_journal import CorrectionJournal,CorrectionConflict

class Accounts:
    def __init__(self,records):
        if not isinstance(records,dict) or not 1<=len(records)<=32:raise ValueError("Account map required")
        self.records={}
        for name,row in records.items():
            if not isinstance(name,str) or not IDENT.fullmatch(name) or not isinstance(row,dict) or set(row)!={"tenant","role","token_sha256"}:raise ValueError("Invalid account")
            p=Principal(row["tenant"],name,row["role"])
            if not isinstance(p.tenant,str) or not IDENT.fullmatch(p.tenant) or p.role not in ROLES or not isinstance(row["token_sha256"],str) or not re.fullmatch(r"[a-f0-9]{64}",row["token_sha256"]):raise ValueError("Invalid account scope")
            self.records[name]=(p,row["token_sha256"])
    def authenticate(self,header):
        try:
            if not isinstance(header,str) or len(header)>1024 or not header.startswith("Basic "):return None
            decoded=base64.b64decode(header[6:],validate=True).decode("ascii")
            name,token=decoded.split(":",1)
            if not 32<=len(token)<=128:return None
            entry=self.records.get(name)
            digest=hashlib.sha256(token.encode()).hexdigest()
            expected=entry[1] if entry else "0"*64
            if not hmac.compare_digest(digest,expected) or entry is None:return None
            return entry[0]
        except (ValueError,UnicodeError,binascii.Error):return None

def _params(raw,allowed):
    p=parse_qs(raw,keep_blank_values=True,max_num_fields=6,strict_parsing=True) if raw else {}
    if not set(p)<=allowed or any(len(v)!=1 for v in p.values()):raise ValueError("Invalid request fields")
    return {k:v[0] for k,v in p.items()}

class WorkspaceApp:
    def __init__(self,accounts,source,*,port=8787,model=None,clock=time.time,proactive=None,corrections=None):
        self.accounts=accounts
        self.source=source
        self.host=f"127.0.0.1:{port}"
        self.model=model
        self.proactive=proactive
        self.corrections=corrections
        self.clock=clock
        self.csrf_key=secrets.token_bytes(32)
    def _csrf(self,p):
        return hmac.new(self.csrf_key,(p.tenant+"|"+p.actor+"|"+p.role).encode(),hashlib.sha256).hexdigest()
    def __call__(self,environ,start_response):
        def reply(status,body,extra=()):
            data=body.encode("utf-8")
            start_response(status,[("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(data))),
                ("Cache-Control","no-store"),("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"),
                ("Referrer-Policy","no-referrer"),("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),*extra])
            return [data]
        if environ.get("REMOTE_ADDR")!="127.0.0.1" or environ.get("HTTP_HOST")!=self.host:
            return reply("403 Forbidden","Loopback host required")
        if environ.get("HTTP_ORIGIN") not in (None,"","http://"+self.host) or environ.get("HTTP_SEC_FETCH_SITE")=="cross-site":
            return reply("403 Forbidden","Cross-origin denied")
        p=self.accounts.authenticate(environ.get("HTTP_AUTHORIZATION"))
        if p is None:return reply("401 Unauthorized","Authentication required",(("WWW-Authenticate",'Basic realm="Vishnu local", charset="UTF-8"'),))
        path=environ.get("PATH_INFO")
        if path not in ("/","/alerts/ack","/corrections/request","/corrections/review"):return reply("404 Not Found","Not found")
        if path=="/alerts/ack" and (self.proactive is None or environ.get("REQUEST_METHOD")!="POST"):
            return reply("405 Method Not Allowed","Acknowledgement unavailable")
        if path.startswith("/corrections/") and (self.corrections is None or environ.get("REQUEST_METHOD")!="POST"):
            return reply("405 Method Not Allowed","Correction workflow unavailable")
        method=environ.get("REQUEST_METHOD")
        if method not in ("GET","POST"):return reply("405 Method Not Allowed","Method denied")
        try:
            raw=environ.get("QUERY_STRING","")
            if len(raw)>1024:raise ValueError("Query too large")
            override=None
            if method=="POST":
                if raw or (path=="/" and self.model is None):return reply("403 Forbidden","Local model is not enabled")
                if environ.get("CONTENT_TYPE","").split(";",1)[0]!="application/x-www-form-urlencoded":raise ValueError("Expected form")
                size=int(environ.get("CONTENT_LENGTH","0"))
                if not 1<=size<=4096:raise ValueError("Invalid form size")
                data=environ["wsgi.input"].read(size)
                if len(data)!=size:raise ValueError("Incomplete form")
                allowed_by_path={"/":{"language","record_id","question","csrf"},
                    "/alerts/ack":{"alert_id","csrf"},
                    "/corrections/request":{"record_id","field","issue","request_key","evidence_digest","csrf"},
                    "/corrections/review":{"record_id","request_key","review_key","outcome","reason","csrf"}}
                allowed=allowed_by_path[path]
                args=_params(data.decode("utf-8"),allowed)
                if not hmac.compare_digest(args.get("csrf",""),self._csrf(p)):return reply("403 Forbidden","Request verification failed")
            else:args=_params(raw,{"language","record_id","intent"})
            language=args.get("language","hinglish")
            record=args.get("record_id") or None
            intent=args.get("intent","briefing")
            if language not in LANGUAGES or intent not in INTENTS:raise ValueError("Invalid selection")
            now=self.clock()
            grant=SourceGrant(p.tenant,"synthetic_fixture_only",now+30)
            checked_scope(p,grant,now)
            reader=VishnuReader(p,grant,self.source(p,grant,now),now=now)
            if path.startswith("/corrections/"):
                if record is None:raise ValueError("A decision must be selected")
                if path=="/corrections/request":
                    e=reader.citation(p,record,now=now)
                    if not hmac.compare_digest(self.corrections._digest(e),args.get("evidence_digest","")):
                        raise CorrectionConflict("Source version changed")
                    self.corrections.request(reader,p,record,field=args.get("field"),issue=args.get("issue"),request_key=args.get("request_key"),now=now)
                else:
                    self.corrections.review(reader,p,record,request_key=args.get("request_key"),review_key=args.get("review_key"),outcome=args.get("outcome"),reason=args.get("reason"),now=now)
                return reply("303 See Other","Review record saved",(("Location","/?"+urlencode({"intent":"explain_decision","record_id":record})),))
            if path=="/alerts/ack":
                aid=args.get("alert_id","")
                if not aid.isascii() or not aid.isdecimal() or len(aid)>15:raise ValueError("Invalid alert ID")
                self.proactive.acknowledge(reader,p,int(aid),now=now)
                return reply("303 See Other","Acknowledged",(("Location","/"),))
            if method=="POST":
                ctx=select_case(reader,p,record,now=now) if record else None
                try:
                    planned=ask(reader,p,args.get("question",""),now=now,language=language,context=ctx,model=self.model)
                except PlannerUnavailable:
                    planned=None
                # Reauthenticate and reacquire a fresh scoped snapshot after inference.
                # Never render old numeric values from the planner's pre-call packet.
                if self.accounts.authenticate(environ.get("HTTP_AUTHORIZATION"))!=p:
                    raise PermissionError("Identity changed")
                finished=self.clock()
                if finished<now or finished>=grant.expires_at:
                    raise EvidenceUnavailable("Question exceeded grant lifetime")
                now=finished
                grant=SourceGrant(p.tenant,"synthetic_fixture_only",now+30)
                checked_scope(p,grant,now)
                fresh=VishnuReader(p,grant,self.source(p,grant,now),now=now)
                if planned is not None:
                    intent=planned["intent"];chosen=planned.get("receipt_id")
                    record=chosen or record
                    if record:
                        before=reader.citation(p,record,now=now)
                        after=fresh.citation(p,record,now=now)
                        if before!=after:raise EvidenceUnavailable("Selected evidence changed during inference")
                    ctx=select_case(fresh,p,record,now=now) if record else None
                    override=answer(fresh,p,{"intent":intent,"receipt_id":chosen},now=now,language=language,context=ctx)
                    override.update(mode="LOCAL_LLM_PLANNER_VERIFIED_RECORDS",intent=intent,receipt_id=chosen)
                else:
                    # A model failure must not make the record viewer unavailable.
                    intent="explain_decision" if record else "briefing"
                    ctx=select_case(fresh,p,record,now=now) if record else None
                    override=answer(fresh,p,{"intent":intent,"receipt_id":record},now=now,language=language,context=ctx)
                    notices={"en":"Language model unavailable or question unsupported. Showing verified records instead. ","hi":"भाषा मॉडल उपलब्ध नहीं है या प्रश्न समर्थित नहीं है। सत्यापित रिकॉर्ड दिखाए जा रहे हैं। ","hinglish":"Language model unavailable hai ya question supported nahi hai. Verified records dikha rahe hain. "}
                    override["text"]=notices[language]+override["text"]
                reader=fresh
            proactive_view=None
            if self.proactive is not None:
                policy=self.proactive.policies.get(p.tenant)
                if policy is not None:
                    proactive_view={"alerts":self.proactive.pending(reader,p,now=now),
                        "briefing":self.proactive.latest_briefing(reader,p,now=now),
                        "ack_csrf":self._csrf(p) if p.actor==policy.owner and p.role in ("administrator","analyst") else None}
            correction_view=None
            if self.corrections is not None and record is not None:
                evidence=reader.citation(p,record,now=now)
                correction_view={"history":self.corrections.history(reader,p,record,now=now),
                    "evidence_digest":self.corrections._digest(evidence),"csrf":self._csrf(p),
                    "request_key":secrets.token_urlsafe(24),"can_request":p.role in ("administrator","analyst","reviewer"),
                    "review_keys":{}}
                if p.role=="reviewer":
                    correction_view["review_keys"]={x["request_key"]:secrets.token_urlsafe(24) for x in correction_view["history"] if x["state"]=="AWAITING_REVIEW" and x["evidence_digest"]==correction_view["evidence_digest"]}
            page=workspace(reader,p,now=now,language=language,intent=intent,record_id=record,answer_override=override,csrf=self._csrf(p) if self.model else None,proactive_view=proactive_view,correction_view=correction_view)
            return reply("200 OK",page)
        except CorrectionConflict:return reply("409 Conflict","Correction unavailable or evidence changed; refresh the selected record.")
        except PermissionError:return reply("403 Forbidden","Scope denied")
        except (EvidenceUnavailable,PlannerUnavailable):return reply("503 Service Unavailable","Evidence or model unavailable; return to record viewer.")
        except (ValueError,KeyError,TypeError,UnicodeError):return reply("400 Bad Request","Invalid request")
        except Exception:return reply("503 Service Unavailable","Source unavailable; no data assumed.")

def main():
    account_path=Path(os.environ["VISHNU_ACCOUNTS_FILE"])
    if os.name=="posix" and account_path.stat().st_mode&0o077:raise ValueError("Account file must be private")
    if account_path.stat().st_size>32768:raise ValueError("Account file too large")
    accounts=Accounts(json.loads(account_path.read_text(encoding="utf-8")))
    dsn_path=Path(os.environ["VISHNU_DATABASE_MAP_FILE"])
    if os.name=="posix" and dsn_path.stat().st_mode&0o077:raise ValueError("Database map must be private")
    if dsn_path.stat().st_size>32768:raise ValueError("Database map too large")
    source=PostgresSnapshotSource(json.loads(dsn_path.read_text(encoding="utf-8")))
    proactive=None
    if os.environ.get("VISHNU_PROACTIVE_CONFIG_FILE"):
        from .vishnu_tick import load_config
        proactive=load_config(os.environ["VISHNU_PROACTIVE_CONFIG_FILE"],accounts)
    corrections=None
    if os.environ.get("VISHNU_CORRECTION_JOURNAL"):
        db=Path(os.environ["VISHNU_CORRECTION_JOURNAL"])
        if os.name=="posix" and (db.parent.stat().st_mode&0o077 or (db.exists() and db.stat().st_mode&0o077)):
            raise PermissionError("Private correction journal directory required")
        os.umask(0o077)
        corrections=CorrectionJournal(db)
    port=int(os.environ.get("VISHNU_PORT","8787"))
    if not 1024<=port<=65535:raise ValueError("Invalid local port")
    from wsgiref.simple_server import WSGIRequestHandler
    class Quiet(WSGIRequestHandler):
        def log_message(self,*args):pass
    model=os.environ.get("VISHNU_LOCAL_MODEL") or None
    if model and os.environ.get("VISHNU_EXPERIMENTAL_LLM")!="1":
        raise PermissionError("No model is language-qualified; experimental opt-in required")
    with make_server("127.0.0.1",port,WorkspaceApp(accounts,source,port=port,model=model,proactive=proactive,corrections=corrections),handler_class=Quiet) as server:
        server.serve_forever()
if __name__=="__main__":main()
