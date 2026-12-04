import unittest
import numpy as np
from garuda_v3.v2_reliability import fit_residual_bands,evaluate_bands,feature_drift

class ReliabilityTests(unittest.TestCase):
    def test_bands(self):
        y=np.arange(20.).reshape(-1,1)
        bands=fit_residual_bands(y,y+2,coverage=.9)
        self.assertEqual(bands["radii"],[2.])
        self.assertFalse(bands["coverage_guaranteed"])
        result=evaluate_bands(y,y+3,bands)
        self.assertEqual(result["empirical_coverage"],[0.])
        self.assertFalse(result["enforcement_authorized"])
    def test_small_calibration_rejected(self):
        with self.assertRaises(ValueError):
            fit_residual_bands([[1]],[[1]])
    def test_drift(self):
        a=np.zeros((30,2))
        b=a.copy()
        b[:,1]=10
        result=feature_drift(a,b)
        self.assertEqual(result["feature_cdf_distance"],[0.,1.])
        self.assertFalse(result["model_update_authorized"])
    def test_nonfinite_and_small_cohorts_rejected(self):
        with self.assertRaises(ValueError):
            feature_drift(np.zeros((29,1)),np.zeros((30,1)))
        with self.assertRaises(ValueError):
            fit_residual_bands([[float("nan")]],[[1]])

if __name__=="__main__":
    unittest.main()
