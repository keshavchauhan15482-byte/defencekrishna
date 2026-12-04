import unittest
import numpy as np
from garuda_v3.v2_evaluation import compare_rollouts, evaluate_learning_candidate
from garuda_v3.v2_service_twin import availability_scenario
from garuda_v3.v2_pilot_observation import pilot_observation

class V2FoundationTests(unittest.TestCase):
    def test_rollout_masks_and_campaigns(self):
        y=np.zeros((3,4,1))
        p=np.ones_like(y)
        b=np.full_like(y,2)
        m=np.ones_like(y,dtype=bool)
        m[:,3]=False
        p[:,3]=np.nan
        result=compare_rollouts(y,p,b,m,["a","a","b"])
        self.assertEqual(result["horizons"][0]["relative_improvement"],.75)
        self.assertEqual(result["horizons"][0]["campaigns"],2)
        self.assertIsNone(result["horizons"][3]["model_mse"])
        self.assertFalse(result["deployment_authorized"])

    def test_rollout_invalid_observed_value(self):
        y=np.zeros((1,4,1))
        y[0,0,0]=np.nan
        with self.assertRaises(ValueError):
            compare_rollouts(y,y,y,np.ones_like(y,dtype=bool),["a"])

    def test_candidate_and_overlap(self):
        x=np.r_[np.full((120,1),-2.),np.full((40,1),2.)]
        y=np.r_[np.zeros(120),np.ones(40)]
        def cohort(prefix):
            return x,y,np.array([prefix+"1"]*80+[prefix+"2"]*80)
        incumbent=np.zeros(len(y))
        result=evaluate_learning_candidate(cohort("t"),cohort("v"),cohort("f"),
                                            incumbent,incumbent,incumbent_threshold=.5,
                                            feature_contract="fixture-v1",source_hashes=["a"*64])
        from garuda_v3.v2_model_artifact import scores
        self.assertEqual(scores(result["candidate_artifact"],x).shape,y.shape)
        self.assertEqual(result["candidate_status"],"REVIEW_CANDIDATE")
        self.assertFalse(result["promotion_authorized"])
        with self.assertRaises(ValueError):
            evaluate_learning_candidate(cohort("t"),cohort("t"),cohort("f"),
                                        incumbent,incumbent,incumbent_threshold=.5)

    def test_twin_propagation_and_cycles(self):
        result=availability_scenario({"a":["b"],"b":["a"],"c":["a"],"d":[]},["b"])
        self.assertEqual(result["dependent_services"],["a","c"])
        self.assertEqual(result["not_flagged"],["d"])
        self.assertFalse(result["execution_authorized"])

    def test_twin_rejects_undeclared_dependency(self):
        with self.assertRaises(ValueError):
            availability_scenario({"a":["unknown"]})

    def test_pilot_fresh_and_stale(self):
        base=dict(now=100,received_at=95,source_authorized=True,contract_supported=True,
                  audit_integrity=True,recovery_rehearsed=True,tenant_isolation_verified=True)
        self.assertEqual(pilot_observation(captured_at=90,**base)["status"],"OBSERVATION_GATES_PASS")
        self.assertEqual(pilot_observation(captured_at=50,**base)["status"],"NOT_READY")
        self.assertEqual(pilot_observation(captured_at=96,**base)["status"],"NOT_READY")
        self.assertFalse(pilot_observation(captured_at=90,**base)["enforcement_authorized"])

if __name__=="__main__":
    unittest.main()
