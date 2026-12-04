import unittest
import numpy as np
from garuda_v3.v2_support_aware import fit_support, apply_support, fit_blend, score_blend

class SupportAwareTests(unittest.TestCase):
    def setUp(self):
        self.history=np.linspace(-1,1,80).reshape(10,8,1)
        self.last=np.zeros((10,1))
        self.target=np.ones((10,4,1))*.1
        self.rule=fit_support(self.history,self.last,self.target)
        self.forecast=np.full((10,4,1),.5)
    def test_outside_history_returns_persistence(self):
        pred,use=apply_support(self.rule,np.ones_like(self.history)*100,
            self.last,self.forecast,alpha=1,max_outside=.1)
        self.assertTrue(np.all(pred==0))
        self.assertFalse(use.any())
    def test_training_residual_cap(self):
        pred,use=apply_support(self.rule,self.history,self.last,self.forecast,
            alpha=1,max_outside=1)
        np.testing.assert_allclose(pred,self.target)
        self.assertTrue(use.all())
    def test_validation_selection_and_final_scoring(self):
        policy=fit_blend(self.rule,self.history,self.last,self.forecast,self.target)
        before=dict(policy)
        result=score_blend(self.rule,policy,self.history,self.last,self.forecast,
                           np.zeros_like(self.target))
        self.assertEqual(policy,before)
        self.assertFalse(result["deployment_authorized"])
        self.assertGreaterEqual(result["learned_coverage"],0)
    def test_persistence_on_validation_when_corrections_hurt(self):
        policy=fit_blend(self.rule,self.history,self.last,self.forecast,
                         np.zeros_like(self.target))
        self.assertEqual(policy["alpha"],0)
    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            apply_support(self.rule,self.history,self.last,self.forecast,alpha=2,max_outside=.1)
        with self.assertRaises(ValueError):
            score_blend(self.rule,{"alpha":1,"max_outside":.1},self.history,self.last,self.forecast,
                        np.full_like(self.target,np.nan))
