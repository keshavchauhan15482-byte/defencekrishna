import unittest
import numpy as np
import pandas as pd
from research_genis_scenario import partitions,evaluate,scenario_clock
from research_genis_state import FEATURES

class ScenarioTests(unittest.TestCase):
    def test_source_clock_strict(self):
        np.testing.assert_allclose(scenario_clock(pd.Series(["08:00:00.125","08:00:10"])),[28800.125,28810])
        for invalid in ("24:00:00","09:60:00","09:00:60","09:00:01x5","2025-01-01"):
            with self.assertRaises(ValueError):scenario_clock(pd.Series([invalid]))

    def test_time_partitions_and_embargo(self):
        times=np.arange(2400)
        features=np.repeat(times[:,None],len(FEATURES),axis=1)
        parts=partitions(times,features)
        self.assertTrue(all(len(x)>0 for x,y in parts))
        for (x,y),(nx,ny) in zip(parts,parts[1:]):
            self.assertGreaterEqual(nx[0,0,0]-y[-1,-1,0],13)
    def test_insufficient(self):
        times=np.arange(24)
        features=np.ones((24,len(FEATURES)))
        self.assertEqual(evaluate(partitions(times,features))["status"],"INSUFFICIENT_SEQUENCES")
    def test_learned_forecast(self):
        rng=np.random.default_rng(42)
        parts=[]
        for n in (50,20,20):
            x=rng.random((n,8,len(FEATURES)))
            y=np.repeat(x[:,-1:,:],4,axis=1)+.1
            parts.append((x,y))
        result=evaluate(parts)
        self.assertEqual(result["status"],"EVALUATED")
        self.assertEqual(result["state_gate"],"PASS")
        self.assertLess(result["final_mse"],result["final_persistence_mse"])

if __name__=="__main__":unittest.main()
