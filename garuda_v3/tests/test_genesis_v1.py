import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from garuda_v3.pramaan_v1 import canonical,key_id
from garuda_v3.genesis_v1 import prepare,GenesisLedger
from garuda_v3.tests.test_v2_continual_rehearsal import ContinualRehearsalTests

class GenesisTests(unittest.TestCase):
    def setUp(self):
        fixture=ContinualRehearsalTests();fixture.setUp()
        self.model=fixture.model;self.cohorts=fixture.inputs()
        self.key=Ed25519PrivateKey.generate()
        self.m=prepare(self.model,self.cohorts,tenant="org-a",job_id="job1",source_hashes=["b"*64],expires_at=1100,reviewer_key_id=key_id(self.key.public_key()))
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.ledger=GenesisLedger(Path(t.name)/"jobs.db")
    def run_job(self,**kw):
        args=dict(manifest=self.m,signature=self.key.sign(canonical(self.m)).hex(),reviewer_public=self.key.public_key(),tenant="org-a",now=1000)
        args.update(kw)
        return self.ledger.run(self.model,self.cohorts,**args)
    def test_actual_offline_training_and_replay(self):
        r=self.run_job()
        self.assertTrue(r["report"]["rollback"]["scores_restored"])
        self.assertFalse(r["promotion_authorized"])
        self.assertEqual(self.run_job(),r)
    def test_expired_wrong_tenant_and_bad_signature(self):
        for changes in ({"now":1100},{"tenant":"org-b"},{"signature":"00"*64}):
            with self.assertRaises(PermissionError):self.run_job(**changes)
    def test_cohort_tamper_rejected(self):
        self.cohorts[1][0][0,0]+=1
        with self.assertRaises(ValueError):self.run_job()

    def test_signed_learning_persists_candidate_without_selection(self):
        from garuda_v3.v2_shadow_registry import ShadowRegistry
        import numpy as np
        registry=ShadowRegistry(Path(self.ledger.path).with_name("models.db"),"org-a")
        args=dict(registry=registry,manifest=self.m,signature=self.key.sign(canonical(self.m)).hex(),
            reviewer_public=self.key.public_key(),tenant="org-a",now=1000)
        result=self.ledger.run_and_register(self.model,self.cohorts,**args)
        self.assertIsNotNone(result["registration"])
        self.assertFalse(result["candidate_selected"])
        self.assertFalse(result["promotion_authorized"])
        self.assertEqual(registry.score_shadow(self.cohorts[-1][0])["artifact_sha256"],self.model["sha256"])
        self.assertEqual(self.ledger.run_and_register(self.model,self.cohorts,**args),result)
        candidate=result["registration"]["artifact_sha256"]
        original=registry.score_shadow(self.cohorts[-1][0])["scores"]
        registry.switch(candidate,expected_version=0)
        reopened=ShadowRegistry(registry.path,"org-a")
        self.assertEqual(reopened.score_shadow(self.cohorts[-1][0])["artifact_sha256"],candidate)
        reopened.switch(self.model["sha256"],expected_version=1)
        np.testing.assert_array_equal(reopened.score_shadow(self.cohorts[-1][0])["scores"],original)
    def test_registry_scope_mismatch_does_not_start_job(self):
        from garuda_v3.v2_shadow_registry import ShadowRegistry
        registry=ShadowRegistry(Path(self.ledger.path).with_name("models.db"),"org-b")
        with self.assertRaises(PermissionError):
            self.ledger.run_and_register(self.model,self.cohorts,registry=registry,manifest=self.m,
                signature=self.key.sign(canonical(self.m)).hex(),reviewer_public=self.key.public_key(),tenant="org-a",now=1000)
        self.assertEqual(self.run_job()["status"],"OFFLINE_EVALUATED")
