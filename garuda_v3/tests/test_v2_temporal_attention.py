import unittest
import numpy as np
from garuda_v3.v2_temporal_attention import graph_history, TemporalAttention, compare_attention

class TemporalAttentionTests(unittest.TestCase):
    def test_graph_context_and_shapes(self):
        x=np.ones((3,8,2,2))
        a=np.ones((3,8,2,2))
        m=np.ones((3,8,2),dtype=bool)
        h,means=graph_history(x,a,m)
        self.assertEqual(h.shape,(3,8,7))
        self.assertEqual(means.shape,(3,8,2))
        model=TemporalAttention(7,2)
        self.assertEqual(model.forward(h,means[:,-1]).data.shape,(3,4,2))
        m[0,0]=False
        with self.assertRaises(ValueError):
            graph_history(x,a,m)

    def test_training_three_seeds(self):
        def cohort(seed):
            rng=np.random.default_rng(seed)
            x=rng.normal(size=(12,8,2,2))
            a=np.ones((12,8,2,2))
            m=np.ones((12,8,2),dtype=bool)
            y=np.repeat(x[:,-1].mean(axis=1)[:,None,:],4,axis=1)+.1
            return x,a,m,y
        result=compare_attention(cohort(1),cohort(2),cohort(3),epochs=2)
        self.assertEqual(len(result["seeds"]),3)
        self.assertTrue(all(np.isfinite(r["final_attention_mse"]) for r in result["seeds"]))
        self.assertFalse(result["deployment_authorized"])

if __name__=="__main__":
    unittest.main()
