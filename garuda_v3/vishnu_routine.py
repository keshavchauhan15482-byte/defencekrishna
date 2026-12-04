"""Bounded L2 duplicate-review queue rehearsal, not production delegation.

Trusted caller supplies current identity, authorized reader and pinned reviewer
key. Only fixture review tickets can be created, never network actions, model
promotion, external tickets, role changes or policy changes.
"""
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .pramaan_v1 import canonical,key_id
from .vishnu_v1 import epoch,EvidenceUnavailable
from .vishnu_postgres import IDENT

ACTION="group_fixture_review"
FIELDS={"schema","grant_id","tenant","actor","action","reviewer_key_id","issued_at","expires_at","max_tickets"}
def digest(obj):return hashlib.sha256(canonical(obj)).hexdigest()

class RoutineQueue:
    def __init__(self,path,reviewer_public):
        if not isinstance(reviewer_public,Ed25519PublicKey):raise ValueError("Pinned reviewer key required")
        self.path=str(path);self.reviewer_public=reviewer_public
        with closing(self._connect()) as c,c:
            c.execute("""CREATE TABLE IF NOT EXISTS vishnu_routine_grants(
                tenant TEXT NOT NULL, grant_id TEXT NOT NULL, digest TEXT NOT NULL,
                PRIMARY KEY(tenant,grant_id))""")
            c.execute("""CREATE TABLE IF NOT EXISTS vishnu_routine_tickets(
                id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, grant_id TEXT NOT NULL,
                evidence_id TEXT NOT NULL, evidence_sha256 TEXT NOT NULL, created_at REAL NOT NULL,
                UNIQUE(tenant,evidence_sha256))""")
            c.execute("""CREATE TABLE IF NOT EXISTS vishnu_routine_requests(
                tenant TEXT NOT NULL, request_id TEXT NOT NULL, actor TEXT NOT NULL,
                grant_digest TEXT NOT NULL, evidence_sha256 TEXT NOT NULL, ticket_id INTEGER NOT NULL,
                created_at REAL NOT NULL, PRIMARY KEY(tenant,request_id))""")
    def _connect(self):
        c=sqlite3.connect(self.path,timeout=2);c.row_factory=sqlite3.Row
        return c
    def verdict(self,reader,p,record_id,request_id,grant,signature,*,now):
        start=time.perf_counter()
        result={"verdict":"DENY","reason":"invalid_or_expired_grant","execution_authorized":False}
        try:
            if not isinstance(grant,dict) or set(grant)!=FIELDS:raise ValueError("grant")
            if grant["schema"]!="vishnu-l2-fixture-review-v1" or grant["action"]!=ACTION:raise ValueError("action")
            if not all(isinstance(grant[k],str) and IDENT.fullmatch(grant[k]) for k in ("tenant","actor","grant_id")):raise ValueError("identity")
            if not isinstance(request_id,str) or not IDENT.fullmatch(request_id):raise ValueError("request")
            if not epoch(now) or not epoch(grant["issued_at"]) or not epoch(grant["expires_at"]):raise ValueError("time")
            if not grant["issued_at"]<=now<grant["expires_at"]<=grant["issued_at"]+3600:raise ValueError("expired")
            if type(grant["max_tickets"]) is not int or not 1<=grant["max_tickets"]<=100:raise ValueError("budget")
            if grant["tenant"]!=p.tenant or grant["actor"]!=p.actor or p.role not in ("administrator","analyst"):raise PermissionError("scope")
            if grant["reviewer_key_id"]!=key_id(self.reviewer_public):raise PermissionError("reviewer")
            if not isinstance(signature,str) or not re.fullmatch("[a-f0-9]{128}",signature):raise ValueError("signature")
            self.reviewer_public.verify(bytes.fromhex(signature),canonical(grant))
            e=reader.citation(p,record_id,now=now)
            if e["scope"]!="synthetic_fixture_only":raise ValueError("scope")
            result.update(verdict="ALLOW_LOCAL_QUEUE",reason="signed_scoped_fixture_review",evidence_sha256=digest(e),grant_digest=digest(grant))
        except (PermissionError,ValueError,TypeError,KeyError,AttributeError,InvalidSignature,EvidenceUnavailable):pass
        result["verdict_seconds"]=time.perf_counter()-start
        return result
    def submit(self,reader,p,record_id,request_id,grant,signature,*,now,clock=None):
        start=time.perf_counter()
        v=self.verdict(reader,p,record_id,request_id,grant,signature,now=now)
        out={**v,"effect_created":False,"ticket_id":None,"scope":"local_fixture_queue_only"}
        if v["verdict"]!="ALLOW_LOCAL_QUEUE":return out
        # Production callers must provide trusted server clock. Tests may freeze time.
        clock=clock or (lambda:time.time())
        with closing(self._connect()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            current=clock()
            fresh=self.verdict(reader,p,record_id,request_id,grant,signature,now=current)
            if fresh["verdict"]!="ALLOW_LOCAL_QUEUE" or fresh.get("evidence_sha256")!=v["evidence_sha256"] or current<now:
                return dict(out,verdict="DENY",reason="expired_or_changed_at_commit")
            ed,gd=v["evidence_sha256"],v["grant_digest"]
            prior=c.execute("SELECT * FROM vishnu_routine_grants WHERE tenant=? AND grant_id=?",(p.tenant,grant["grant_id"])).fetchone()
            if prior is not None and prior["digest"]!=gd:return dict(out,verdict="DENY",reason="grant_identity_conflict")
            previous=c.execute("SELECT * FROM vishnu_routine_requests WHERE tenant=? AND request_id=?",(p.tenant,request_id)).fetchone()
            if previous is not None:
                if (previous["actor"],previous["grant_digest"],previous["evidence_sha256"])!=(p.actor,gd,ed):return dict(out,verdict="DENY",reason="request_identity_conflict")
                return dict(out,ticket_id=previous["ticket_id"],reason="idempotent_retry")
            ticket=c.execute("SELECT id FROM vishnu_routine_tickets WHERE tenant=? AND evidence_sha256=?",(p.tenant,ed)).fetchone()
            created=False
            if ticket is None:
                count=c.execute("SELECT count(*) FROM vishnu_routine_tickets WHERE tenant=? AND grant_id=?",(p.tenant,grant["grant_id"])).fetchone()[0]
                if count>=grant["max_tickets"]:return dict(out,verdict="DENY",reason="ticket_budget_exhausted")
                cur=c.execute("INSERT INTO vishnu_routine_tickets(tenant,grant_id,evidence_id,evidence_sha256,created_at) VALUES(?,?,?,?,?)",(p.tenant,grant["grant_id"],record_id,ed,current))
                tid=cur.lastrowid;created=True
            else:tid=ticket["id"]
            c.execute("INSERT OR IGNORE INTO vishnu_routine_grants VALUES(?,?,?)",(p.tenant,grant["grant_id"],gd))
            c.execute("INSERT INTO vishnu_routine_requests(tenant,request_id,actor,grant_digest,evidence_sha256,ticket_id,created_at) VALUES(?,?,?,?,?,?,?)",(p.tenant,request_id,p.actor,gd,ed,tid,current))
        return dict(out,ticket_id=tid,effect_created=created,reason="ticket_created" if created else "duplicate_grouped",elapsed_seconds=time.perf_counter()-start)
