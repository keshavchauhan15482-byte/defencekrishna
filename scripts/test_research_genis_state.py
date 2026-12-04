import unittest
import numpy as np
import pandas as pd
from research_genis_state import timestamp, make_windows, sequences, evaluate, SPLIT, FEATURES

class GenisStateTests(unittest.TestCase):
    def test_timestamp_full_date_and_epoch(self):
        a=timestamp(pd.Series(["2025-01-01 00:00:00","2025-01-01 00:00:10"]))
        self.assertEqual(a[1]-a[0],10)
        np.testing.assert_allclose(a,timestamp(pd.Series(["1735689600","1735689610"])))
        with self.assertRaises(ValueError):timestamp(pd.Series(["00:00:01"]))
    def test_closed_flow_bucket_and_no_future_features(self):
        f=pd.DataFrame({"StartTime":["1735689600"],"LastTime":["1735689612"],
           "TotPkts":["4"],"TotBytes":["300"],"Dur":["12"],"SrcPkts":["3"],"DstPkts":["1"]})
        times,x=make_windows(f)
        self.assertEqual(times[0],173568961)
        self.assertAlmostEqual(x[0,-1],.75)
        f["LastTime"]="1735689599"
        with self.assertRaises(ValueError):make_windows(f)
    def test_sequences_do_not_cross_gaps(self):
        features=np.ones((24,len(FEATURES)))
        times=np.r_[np.arange(12),np.arange(13,25)]
        x,y=sequences(times,features)
        self.assertEqual(x.shape,(2,8,len(FEATURES)))
        times[5:]+=1
        self.assertEqual(len(sequences(times,features)[0]),1)
    def test_synthetic_evaluation(self):
        cohorts={}
        rng=np.random.default_rng(42)
        for names in SPLIT.values():
            for name in names:
                x=rng.random((12,8,len(FEATURES)))
                y=np.repeat(x[:,-1:,:],4,axis=1)+.1
                cohorts[name]=(x,y)
        report=evaluate(cohorts)
        self.assertEqual(report["status"],"DIAGNOSTIC_COMPLETED")
        self.assertFalse(report["deployment_authorized"])
        self.assertFalse(report["independent_qualification"])
    def test_insufficient_split(self):
        self.assertEqual(evaluate({})["status"],"INSUFFICIENT_CONTIGUOUS_HISTORY")

if __name__=="__main__":unittest.main()
