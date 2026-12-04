import copy
import unittest
import numpy as np
from garuda_v3.v2_model_artifact import make_artifact,verify_artifact,scores,rehearse_rollback

class V2ArtifactTests(unittest.TestCase):
    def model(self, coefficient=1, contract="fixture-v1"):
        return make_artifact([coefficient],0,[0],[1],.5,
                             feature_contract=contract,source_hashes=["a"*64])
    def test_integrity_and_rollback(self):
        incumbent,candidate=self.model(),self.model(2)
        self.assertNotEqual(incumbent["sha256"],candidate["sha256"])
        report=rehearse_rollback(incumbent,candidate,[[-1],[1]])
        self.assertTrue(report["scores_restored"])
        self.assertFalse(report["production_rollback_verified"])
        self.assertFalse(report["promotion_authorized"])
    def test_tamper_rejected(self):
        changed=copy.deepcopy(self.model())
        changed["payload"]["coef"][0]=2
        with self.assertRaises(ValueError):
            verify_artifact(changed)
    def test_contract_mismatch(self):
        with self.assertRaises(ValueError):
            rehearse_rollback(self.model(),self.model(contract="other"),[[1]])
    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            scores(self.model(),[[float("nan")]])
        with self.assertRaises(ValueError):
            make_artifact([1],0,[0],[0],.5,feature_contract="x",source_hashes=["a"*64])
