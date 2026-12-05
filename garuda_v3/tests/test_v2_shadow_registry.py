import copy
import sqlite3
import tempfile
import unittest
from pathlib import Path
import numpy as np
from garuda_v3.v2_continual_rehearsal import rehearsal
from garuda_v3.v2_model_artifact import make_artifact
from garuda_v3.v2_shadow_registry import ShadowRegistry

class ShadowRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"models.db"
        self.inc=make_artifact([.01],0,[0],[1],.99,feature_contract="synthetic-v1",source_hashes=["a"*64])
        self.reg=ShadowRegistry(self.path,"org-a");self.reg.initialize(self.inc)
        def cohort(n,offset,prefix):
            y=np.arange(n)%2
            x=(np.where(y==1,2.,-2.)+offset+np.arange(n)*.00001).reshape(-1,1)
            return x,y,np.array([prefix+str((i//2)%2) for i in range(n)])
        # Positive offset in the final cohort shifts every negative above the
        # validation threshold. Use a lower-offset positive-control cohort;
        # separately verify rejection of the shifted negative-control cohort.
        self.final=cohort(240,-.09,"f")
        self.report=rehearsal(self.inc,cohort(200,0,"r"),cohort(40,.03,"n"),cohort(240,.06,"v"),self.final,source_hashes=["b"*64])
        self.assertEqual(self.report["evaluation"]["candidate_status"],"REVIEW_CANDIDATE")
    def test_train_register_restart_restore(self):
        before=self.reg.score_shadow(self.final[0])
        registered=self.reg.register(self.report)
        self.assertEqual(self.reg.register(self.report),registered)
        self.reg.switch(registered["artifact_sha256"],expected_version=0)
        reopened=ShadowRegistry(self.path,"org-a")
        trial=reopened.score_shadow(self.final[0])
        self.assertFalse(np.array_equal(before["scores"],trial["scores"]))
        reopened.switch(self.inc["sha256"],expected_version=1)
        after=ShadowRegistry(self.path,"org-a").score_shadow(self.final[0])
        np.testing.assert_array_equal(before["scores"],after["scores"])
        self.assertFalse(after["promotion_authorized"])
        self.assertEqual([r["action"] for r in reopened.history()],["INITIALIZE","SHADOW_SELECT","ROLLBACK"])
    def test_reject_distribution_shift(self):
        x,y,g=self.final
        shifted=(x+.18,y,g)
        # Exercise the actual gate via a fresh rehearsal, not a forged report.
        def cohort(n,offset,prefix):
            y=np.arange(n)%2
            x=(np.where(y==1,2.,-2.)+offset+np.arange(n)*.00001).reshape(-1,1)
            return x,y,np.array([prefix+str((i//2)%2) for i in range(n)])
        report=rehearsal(self.inc,cohort(200,0,"r"),cohort(40,.03,"n"),cohort(240,.06,"v"),shifted,source_hashes=["b"*64])
        self.assertEqual(report["evaluation"]["candidate_status"],"NOT_QUALIFIED")
        with self.assertRaises(ValueError):self.reg.register(report)
    def test_reject_failed_candidate(self):
        bad=copy.deepcopy(self.report);bad["evaluation"]["candidate_status"]="NOT_QUALIFIED"
        with self.assertRaises(ValueError):self.reg.register(bad)
    def test_scope_and_compare_and_swap(self):
        d=self.reg.register(self.report)["artifact_sha256"]
        other=ShadowRegistry(self.path,"org-b");other.initialize(self.inc)
        with self.assertRaises(ValueError):other.switch(d,expected_version=0)
        self.reg.switch(d,expected_version=0)
        with self.assertRaises(ValueError):self.reg.switch(self.inc["sha256"],expected_version=0)
    def test_audit_failure_is_atomic(self):
        d=self.reg.register(self.report)["artifact_sha256"]
        with sqlite3.connect(self.path) as c:
            c.execute("CREATE TRIGGER fail_audit BEFORE INSERT ON shadow_audit BEGIN SELECT RAISE(ABORT,'fixture failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):self.reg.switch(d,expected_version=0)
        self.assertEqual(self.reg.score_shadow(self.final[0])["version"],0)
    def test_tampered_artifact_fails_closed(self):
        d=self.reg.register(self.report)["artifact_sha256"]
        self.reg.switch(d,expected_version=0)
        with sqlite3.connect(self.path) as c:
            c.execute("UPDATE shadow_models SET artifact=? WHERE tenant=? AND digest=?",("{}", "org-a",d))
        with self.assertRaises((ValueError,KeyError)):self.reg.score_shadow(self.final[0])
