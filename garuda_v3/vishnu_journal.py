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
                return self._receipt(prior)
            c.execute("""INSERT INTO vishnu_correction_requests VALUES(?,?,?,?,?,?,?,?,?)""",(*values,now))
            c.execute("""INSERT INTO vishnu_correction_audit(tenant,request_key,event,recorded_at)
                         VALUES(?,?,?,?)""",(principal.tenant,request_key,"CORRECTION_REQUESTED",now))
            row=c.execute("SELECT * FROM vishnu_correction_requests WHERE tenant=? AND request_key=?",
                          (principal.tenant,request_key)).fetchone()
            return self._receipt(row)

    @staticmethod
    def _receipt(row):
        return {"request_key":row["request_key"],"evidence_id":row["evidence_id"],
                "evidence_digest":row["evidence_digest"],"field":row["field"],"issue":row["issue"],
                "requested_at":utc(row["requested_at"]),"state":"AWAITING_REVIEW",
                "source_changed":False,"model_retrained":False,"execution_authorized":False}

    def history(self,reader,principal,record_id,*,now):
        reader.citation(principal,record_id,now=now)
        with closing(self._connect()) as c:
            rows=c.execute("""SELECT * FROM vishnu_correction_requests WHERE tenant=? AND evidence_id=?
                            ORDER BY requested_at DESC, request_key LIMIT 50""",
                           (principal.tenant,record_id)).fetchall()
            return [self._receipt(r) for r in rows]
