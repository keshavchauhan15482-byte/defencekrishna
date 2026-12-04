"""Local Vishnu correction-request journal. No change to source evidence.

The caller supplies a currently authorized reader and authenticated principal.
SQLite is a development adapter only; no public endpoint or tenant database
migration. Typed requests contain no arbitrary user text or packet data.
"""
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from garuda_v3.vishnu_v1 import epoch, utc

FIELDS=frozenset(("decision_reason","approval_actor","policy_version","source_time","classification"))
ISSUES=frozenset(("incorrect","missing","conflicting"))
REVIEW_OUTCOMES=frozenset(("DISPUTE_ACCEPTED","DISPUTE_REJECTED"))
REVIEW_REASONS=frozenset(("source_confirmation_required","evidence_consistent","evidence_conflict","insufficient_support"))
KEY=re.compile(r"^[A-Za-z0-9_-]{16,80}$")

class CorrectionConflict(ValueError):
    pass

class CorrectionJournal:
    def __init__(self,path):
        self.path=str(path)
        with closing(self._connect()) as c, c:
            c.execute("""CREATE TABLE IF NOT EXISTS vishnu_correction_requests(
                tenant TEXT NOT NULL, request_key TEXT NOT NULL, actor TEXT NOT NULL,
                role TEXT NOT NULL, evidence_id TEXT NOT NULL, evidence_digest TEXT NOT NULL,
                field TEXT NOT NULL, issue TEXT NOT NULL, requested_at REAL NOT NULL,
                PRIMARY KEY(tenant,request_key))""")
            c.execute("""CREATE TABLE IF NOT EXISTS vishnu_correction_audit(
                id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, request_key TEXT NOT NULL,
                event TEXT NOT NULL, recorded_at REAL NOT NULL,
                UNIQUE(tenant,request_key,event))""")

            c.execute("""CREATE TABLE IF NOT EXISTS vishnu_correction_reviews(
                tenant TEXT NOT NULL, request_key TEXT NOT NULL, reviewer TEXT NOT NULL,
                review_key TEXT NOT NULL, outcome TEXT NOT NULL, reason TEXT NOT NULL,
                reviewed_at REAL NOT NULL, PRIMARY KEY(tenant,request_key),
                UNIQUE(tenant,review_key))""")

    def _connect(self):
        c=sqlite3.connect(self.path,timeout=5)
        c.row_factory=sqlite3.Row
        return c

    @staticmethod
    def _digest(evidence):
        # Source projection is immutable; hash identifies this observed version.
        data=json.dumps(evidence,sort_keys=True,separators=(",",":"),allow_nan=False)
        return hashlib.sha256(data.encode()).hexdigest()

    def request(self,reader,principal,record_id,*,field,issue,request_key,now):
        if (not isinstance(field,str) or field not in FIELDS or
            not isinstance(issue,str) or issue not in ISSUES or
            not isinstance(request_key,str) or not KEY.fullmatch(request_key) or not epoch(now)):
            raise ValueError("Invalid typed correction request")
        evidence=reader.citation(principal,record_id,now=now)
        if principal.role not in ("administrator","analyst","reviewer"):
            raise PermissionError("Role cannot request correction")
        digest=self._digest(evidence)
        values=(principal.tenant,request_key,principal.actor,principal.role,
                record_id,digest,field,issue)
        with closing(self._connect()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            prior=c.execute("SELECT * FROM vishnu_correction_requests WHERE tenant=? AND request_key=?",
                            (principal.tenant,request_key)).fetchone()
            if prior is not None:
                keys=("tenant","request_key","actor","role","evidence_id","evidence_digest","field","issue")
                if tuple(prior[k] for k in keys)!=values:
                    raise CorrectionConflict("Request key already bound to a different proposal")
                return self._current_receipt(c,prior)
            c.execute("""INSERT INTO vishnu_correction_requests VALUES(?,?,?,?,?,?,?,?,?)""",(*values,now))
            c.execute("""INSERT INTO vishnu_correction_audit(tenant,request_key,event,recorded_at)
                         VALUES(?,?,?,?)""",(principal.tenant,request_key,"CORRECTION_REQUESTED",now))
            row=c.execute("SELECT * FROM vishnu_correction_requests WHERE tenant=? AND request_key=?",
                          (principal.tenant,request_key)).fetchone()
            return self._current_receipt(c,row)

    @staticmethod
    def _receipt(row):
        return {"request_key":row["request_key"],"evidence_id":row["evidence_id"],
                "evidence_digest":row["evidence_digest"],"field":row["field"],"issue":row["issue"],
                "requested_at":utc(row["requested_at"]),"state":"AWAITING_REVIEW",
                "source_changed":False,"model_retrained":False,"execution_authorized":False}

    def _current_receipt(self,c,row):
        result=self._receipt(row)
        review=c.execute("""SELECT * FROM vishnu_correction_reviews
            WHERE tenant=? AND request_key=?""",(row["tenant"],row["request_key"])).fetchone()
        if review is not None:
            result.update(state=review["outcome"],reviewer=review["reviewer"],
                reviewed_at=utc(review["reviewed_at"]),review_reason=review["reason"],
                source_refresh_required=review["outcome"]=="DISPUTE_ACCEPTED")
        return result

    def review(self,reader,principal,record_id,*,request_key,review_key,outcome,reason,now):
        # Review records only whether a dispute is justified. It cannot change
        # the underlying receipt or supply a new approver, policy or label.
        if principal.role!="reviewer":raise PermissionError("Reviewer role required")
        if (not isinstance(request_key,str) or not KEY.fullmatch(request_key) or
            not isinstance(review_key,str) or not KEY.fullmatch(review_key) or
            not isinstance(outcome,str) or outcome not in REVIEW_OUTCOMES or
            not isinstance(reason,str) or reason not in REVIEW_REASONS):
            raise ValueError("Invalid typed review")
        evidence=reader.citation(principal,record_id,now=now)
        digest=self._digest(evidence)
        with closing(self._connect()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            row=c.execute("""SELECT * FROM vishnu_correction_requests
                WHERE tenant=? AND request_key=? AND evidence_id=?""",
                (principal.tenant,request_key,record_id)).fetchone()
            if row is None:raise CorrectionConflict("Request unavailable in authorized scope")
            if row["actor"]==principal.actor:raise PermissionError("Independent reviewer required")
            if digest!=row["evidence_digest"]:raise CorrectionConflict("Source version changed; refresh request")
            if now<row["requested_at"]:raise CorrectionConflict("Review predates request")
            existing=c.execute("""SELECT * FROM vishnu_correction_reviews
                WHERE tenant=? AND request_key=?""",(principal.tenant,request_key)).fetchone()
            if existing is not None:
                if tuple(existing[k] for k in ("reviewer","review_key","outcome","reason"))!=(principal.actor,review_key,outcome,reason):
                    raise CorrectionConflict("Review already recorded")
                return self._current_receipt(c,row)
            if c.execute("SELECT 1 FROM vishnu_correction_reviews WHERE tenant=? AND review_key=?",
                         (principal.tenant,review_key)).fetchone():
                raise CorrectionConflict("Review key already in use")
            c.execute("INSERT INTO vishnu_correction_reviews VALUES(?,?,?,?,?,?,?)",
                      (principal.tenant,request_key,principal.actor,review_key,outcome,reason,now))
            c.execute("""INSERT INTO vishnu_correction_audit(tenant,request_key,event,recorded_at)
                VALUES(?,?,?,?)""",(principal.tenant,request_key,outcome,now))
            return self._current_receipt(c,row)

    def history(self,reader,principal,record_id,*,now):
        reader.citation(principal,record_id,now=now)
        with closing(self._connect()) as c:
            rows=c.execute("""SELECT * FROM vishnu_correction_requests WHERE tenant=? AND evidence_id=?
                            ORDER BY requested_at DESC, request_key LIMIT 50""",
                           (principal.tenant,record_id)).fetchall()
            return [self._current_receipt(c,r) for r in rows]
