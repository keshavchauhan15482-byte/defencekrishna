"""Genesis: signed, bounded offline learning jobs; never production promotion."""
import hashlib
import json
import re
import sqlite3
from contextlib import closing
import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .pramaan_v1 import canonical,key_id,finite
from .v2_continual_rehearsal import rehearsal,_cohort
from .v2_model_artifact import verify_artifact

IDENT=re.compile(r"^[A-Za-z0-9_-]{1,64}$")
HEX=re.compile(r"^[a-f0-9]{64}$")
def prepare(incumbent,cohorts,*,tenant,job_id,source_hashes,expires_at,reviewer_key_id):
    if any(not isinstance(x,str) or not IDENT.fullmatch(x) for x in (tenant,job_id)):raise ValueError("Invalid job identity")
    if not isinstance(reviewer_key_id,str) or not HEX.fullmatch(reviewer_key_id):raise ValueError("Invalid reviewer key")
    if not finite(expires_at) or expires_at<=0:raise ValueError("Invalid expiry")
    if not isinstance(source_hashes,(tuple,list)) or not source_hashes or len(source_hashes)>32 or any(not isinstance(x,str) or not HEX.fullmatch(x) for x in source_hashes) or len(set(source_hashes))!=len(source_hashes):raise ValueError("Invalid source hashes")
    if len(cohorts)!=4:raise ValueError("Exactly four frozen cohorts required")
    width=len(verify_artifact(incumbent)["coef"])
    if not 1<=width<=128:raise ValueError("Feature budget exceeded")
    out=[];size=0
    for cohort in cohorts:
        x,y,g=_cohort(cohort)
        size+=len(x)
        if len(x)>5000 or size>12000 or x.shape[1]!=width or any(len(str(v))>128 for v in g):raise ValueError("Cohort budget exceeded")
        x=np.ascontiguousarray(x,dtype="<f8")
        y=np.ascontiguousarray(y,dtype="<i8")
        g=np.asarray(g,dtype=str).copy()
        h=hashlib.sha256(canonical({"shape":list(x.shape),"groups":g.tolist()}))
        h.update(x.tobytes());h.update(y.tobytes())
        out.append({"rows":len(x),"sha256":h.hexdigest()})
    return {"schema":"genesis-offline-job-v1","tenant":tenant,"job_id":job_id,"incumbent_sha256":incumbent["sha256"],
        "cohorts":out,"source_hashes":sorted(source_hashes),"feature_width":width,"max_new_fraction":.25,
        "expires_at":expires_at,"reviewer_key_id":reviewer_key_id,"scope":"offline_only"}

class GenesisLedger:
    def __init__(self,path):
        self.path=str(path)
        with closing(sqlite3.connect(self.path)) as c,c:
            c.execute("""CREATE TABLE IF NOT EXISTS genesis_jobs(tenant TEXT NOT NULL,job_id TEXT NOT NULL,
            manifest_sha256 TEXT NOT NULL,state TEXT NOT NULL,report TEXT,PRIMARY KEY(tenant,job_id))""")
    def run(self,incumbent,cohorts,*,manifest,signature,reviewer_public,tenant,now):
        if not isinstance(reviewer_public,Ed25519PublicKey) or not isinstance(manifest,dict) or not finite(now):raise PermissionError("Trusted approval required")
        try:
            reviewer_public.verify(bytes.fromhex(signature),canonical(manifest))
        except (InvalidSignature,ValueError,TypeError):raise PermissionError("Invalid reviewer signature")
        if manifest.get("tenant")!=tenant or not finite(manifest.get("expires_at")) or not now<manifest["expires_at"]<=now+86400:raise PermissionError("Wrong tenant or expired approval")
        # Freeze defensive copies, so mutation after hashing cannot change training data.
        frozen=[]
        for cohort in cohorts:
            x,y,g=_cohort(cohort)
            frozen.append((x.copy(),y.copy(),g.copy()))
        incumbent=json.loads(canonical(incumbent))
        expected=prepare(incumbent,frozen,tenant=tenant,job_id=manifest["job_id"],source_hashes=manifest["source_hashes"],expires_at=manifest["expires_at"],reviewer_key_id=key_id(reviewer_public))
        if manifest!=expected:raise ValueError("Frozen job evidence mismatch")
        digest=hashlib.sha256(canonical(manifest)).hexdigest()
        job=manifest["job_id"]
        with closing(sqlite3.connect(self.path,timeout=5)) as c,c:
            c.execute("BEGIN IMMEDIATE")
            row=c.execute("SELECT manifest_sha256,state,report FROM genesis_jobs WHERE tenant=? AND job_id=?",(tenant,job)).fetchone()
            if row:
                if row[0]!=digest:raise ValueError("Job identity conflict")
                if row[1]=="COMPLETE":return json.loads(row[2])
                raise ValueError("Job already attempted; independent review required")
            c.execute("INSERT INTO genesis_jobs VALUES(?,?,?,'STARTED',NULL)",(tenant,job,digest))
        try:
            result=rehearsal(incumbent,*frozen,source_hashes=manifest["source_hashes"],max_new_fraction=.25)
            report={"job_id":job,"manifest_sha256":digest,"status":"OFFLINE_EVALUATED",
                "review_signature_verified":True,"source_authenticity_verified":False,
                "promotion_authorized":False,"production_learning_enabled":False,"report":result}
            encoded=json.dumps(report,allow_nan=False,sort_keys=True)
            with closing(sqlite3.connect(self.path,timeout=5)) as c,c:
                c.execute("UPDATE genesis_jobs SET state='COMPLETE',report=? WHERE tenant=? AND job_id=?",(encoded,tenant,job))
            return report
        except BaseException:
            with closing(sqlite3.connect(self.path,timeout=5)) as c,c:
                c.execute("UPDATE genesis_jobs SET state='FAILED' WHERE tenant=? AND job_id=?",(tenant,job))
            raise

    def run_and_register(self,incumbent,cohorts,*,registry,manifest,signature,reviewer_public,tenant,now):
        """Register a completed signed rehearsal for offline review; never select it.

        A completed ledger job is replayable if the registry transaction fails.
        Both local stores are trusted-host rehearsal adapters, not production
        authentication boundaries. Registry selection requires a separate call.
        """
        from .v2_shadow_registry import ShadowRegistry
        if not isinstance(registry,ShadowRegistry) or registry.tenant!=tenant:
            raise PermissionError("Scoped offline registry required")
        result=self.run(incumbent,cohorts,manifest=manifest,signature=signature,
            reviewer_public=reviewer_public,tenant=tenant,now=now)
        registration=None
        if result["report"]["evaluation"]["candidate_status"]=="REVIEW_CANDIDATE":
            registry.initialize(incumbent)
            registration=registry.register(result["report"])
        return {"job":result,"registration":registration,
            "scope":"offline_review_only","candidate_selected":False,
            "production_learning_enabled":False,"promotion_authorized":False}
