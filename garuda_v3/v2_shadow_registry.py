"""Durable offline challenger registry. No production model or policy writes.

The caller is a trusted local evaluation harness, not a user or network
identity. Candidate selection is restricted to shadow rehearsal. Report
hashes identify bytes, not source authenticity or reviewer certification.
"""
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from .v2_model_artifact import canonical,verify_artifact,scores

IDENT=re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SHA=re.compile(r"^[a-f0-9]{64}$")
MAX_BYTES=512*1024

def _check_id(value):
    if not isinstance(value,str) or not IDENT.fullmatch(value):
        raise ValueError("Invalid registry scope")

def _encode(value):
    raw=canonical(value)
    if len(raw)>MAX_BYTES:raise ValueError("Artifact/report exceeds registry budget")
    return raw.decode(),hashlib.sha256(raw).hexdigest()

class ShadowRegistry:
    def __init__(self,path,tenant):
        _check_id(tenant)
        self.path=str(path);self.tenant=tenant
        with closing(self._connect()) as c,c:
            c.execute("""CREATE TABLE IF NOT EXISTS shadow_models(
                tenant TEXT NOT NULL, digest TEXT NOT NULL, artifact TEXT NOT NULL,
                evidence_digest TEXT, evidence TEXT, kind TEXT NOT NULL,
                PRIMARY KEY(tenant,digest))""")
            c.execute("""CREATE TABLE IF NOT EXISTS shadow_pointer(
                tenant TEXT PRIMARY KEY, incumbent TEXT NOT NULL,
                current_model TEXT NOT NULL, version INTEGER NOT NULL)""")
            c.execute("""CREATE TABLE IF NOT EXISTS shadow_audit(
                tenant TEXT NOT NULL, version INTEGER NOT NULL, action TEXT NOT NULL,
                prior TEXT, selected TEXT NOT NULL, PRIMARY KEY(tenant,version))""")
    def _connect(self):
        c=sqlite3.connect(self.path,timeout=5);c.row_factory=sqlite3.Row
        return c
    def _read(self,c,digest):
        if not isinstance(digest,str) or not SHA.fullmatch(digest):raise ValueError("Invalid digest")
        row=c.execute("SELECT * FROM shadow_models WHERE tenant=? AND digest=?",(self.tenant,digest)).fetchone()
        if row is None:raise ValueError("Artifact unavailable in scoped registry")
        a=json.loads(row["artifact"]);verify_artifact(a)
        if a["sha256"]!=digest:raise ValueError("Registry artifact digest mismatch")
        if row["kind"]=="CANDIDATE":
            evidence=json.loads(row["evidence"])
            if _encode(evidence)[1]!=row["evidence_digest"]:raise ValueError("Registry evidence digest mismatch")
            self._check_report(evidence,a)
        elif row["kind"]!="INCUMBENT":raise ValueError("Unexpected model kind")
        return a,row
    def _state(self,c):
        row=c.execute("SELECT * FROM shadow_pointer WHERE tenant=?",(self.tenant,)).fetchone()
        if row is None:raise ValueError("Registry not initialized")
        return dict(row)
    def initialize(self,artifact):
        verify_artifact(artifact)
        raw,_=_encode(artifact);digest=artifact["sha256"]
        with closing(self._connect()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            prior=c.execute("SELECT incumbent FROM shadow_pointer WHERE tenant=?",(self.tenant,)).fetchone()
            if prior is not None:
                if prior["incumbent"]!=digest:raise ValueError("Incumbent is immutable")
                self._read(c,digest)
                return self._state(c)
            c.execute("INSERT INTO shadow_models VALUES(?,?,?,?,?,?)",(self.tenant,digest,raw,None,None,"INCUMBENT"))
            c.execute("INSERT INTO shadow_pointer VALUES(?,?,?,0)",(self.tenant,digest,digest))
            c.execute("INSERT INTO shadow_audit VALUES(?,?,?,?,?)",(self.tenant,0,"INITIALIZE",None,digest))
            return self._state(c)
    @staticmethod
    def _check_report(report,artifact):
        e=report["evaluation"];r=report["rollback"]
        if (e["candidate_artifact"]!=artifact or
            e["candidate_status"]!="REVIEW_CANDIDATE" or e["minimum_sample_gate"] is not True or
            r["candidate_sha256"]!=artifact["sha256"] or r["scores_restored"] is not True or
            e["promotion_authorized"] is not False or report["promotion_authorized"] is not False or
            report["production_learning_enabled"] is not False or
            r["production_rollback_verified"] is not False):
            raise ValueError("Candidate is not eligible even for offline rehearsal")
        return r["incumbent_sha256"]
    def register(self,report):
        a=report["evaluation"]["candidate_artifact"];verify_artifact(a)
        source=self._check_report(report,a)
        raw,_=_encode(a);evidence,ed=_encode(report);digest=a["sha256"]
        with closing(self._connect()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            state=self._state(c);inc,_=self._read(c,state["incumbent"])
            if (source!=state["incumbent"] or digest==source or
                inc["payload"]["feature_contract"]!=a["payload"]["feature_contract"]):
                raise ValueError("Candidate is incompatible with frozen incumbent")
            row=c.execute("SELECT evidence_digest FROM shadow_models WHERE tenant=? AND digest=?",(self.tenant,digest)).fetchone()
            if row:
                if row["evidence_digest"]!=ed:raise ValueError("Candidate report conflict")
                self._read(c,digest)
            else:
                c.execute("INSERT INTO shadow_models VALUES(?,?,?,?,?,?)",(self.tenant,digest,raw,ed,evidence,"CANDIDATE"))
        return {"artifact_sha256":digest,"evidence_sha256":ed,"scope":"offline_shadow_only","promotion_authorized":False}
    def switch(self,digest,*,expected_version):
        if type(expected_version) is not int or expected_version<0:raise ValueError("Expected version required")
        with closing(self._connect()) as c,c:
            c.execute("BEGIN IMMEDIATE")
            state=self._state(c)
            if state["version"]!=expected_version:raise ValueError("Concurrent registry change")
            a,row=self._read(c,digest)
            inc,_=self._read(c,state["incumbent"])
            if a["payload"]["feature_contract"]!=inc["payload"]["feature_contract"]:raise ValueError("Feature contract changed")
            if row["kind"]=="CANDIDATE":
                if self._check_report(json.loads(row["evidence"]),a)!=state["incumbent"]:raise ValueError("Incumbent mismatch")
            version=expected_version+1
            c.execute("UPDATE shadow_pointer SET current_model=?,version=? WHERE tenant=?",(digest,version,self.tenant))
            c.execute("INSERT INTO shadow_audit VALUES(?,?,?,?,?)",(self.tenant,version,"ROLLBACK" if digest==state["incumbent"] else "SHADOW_SELECT",state["current_model"],digest))
            return {"version":version,"artifact_sha256":digest,"scope":"offline_shadow_only","promotion_authorized":False}
    def score_shadow(self,features):
        with closing(self._connect()) as c:
            c.execute("BEGIN")
            state=self._state(c);a,_=self._read(c,state["current_model"])
            return {"version":state["version"],"artifact_sha256":a["sha256"],"scores":scores(a,features),
                "scope":"offline_shadow_only","production_rollback_verified":False,"promotion_authorized":False}
    def history(self):
        with closing(self._connect()) as c:
            return [dict(r) for r in c.execute("SELECT version,action,prior,selected FROM shadow_audit WHERE tenant=? ORDER BY version",(self.tenant,))]
