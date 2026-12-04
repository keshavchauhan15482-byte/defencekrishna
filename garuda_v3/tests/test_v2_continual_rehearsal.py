import unittest
import numpy as np
from garuda_v3.v2_model_artifact import make_artifact
from garuda_v3.v2_continual_rehearsal import rehearsal

class ContinualRehearsalTests(unittest.TestCase):
    def setUp(self):
        self.model=make_artifact([.01],0,[0],[1],.99,
            feature_contract="synthetic-v1",source_hashes=["a"*64])
    def cohort(self,n,offset,prefix):
        y=np.arange(n)%2
        x=(np.where(y==1,2.,-2.)+offset+np.arange(n)*.00001).reshape(-1,1)
        return x,y,np.array([prefix+str(i%2) for i in range(n)])
    def inputs(self):
        return (self.cohort(200,.0,"r"),self.cohort(40,.03,"n"),
                self.cohort(240,.06,"v"),self.cohort(240,.09,"f"))
    def test_rehearsal_and_rollback(self):
        report=rehearsal(self.model,*self.inputs(),source_hashes=["b"*64])
        self.assertTrue(report["rollback"]["scores_restored"])
        self.assertFalse(report["production_learning_enabled"])
        self.assertFalse(report["promotion_authorized"])
    def test_duplicate_across_cohorts(self):
        old,new,val,test=self.inputs()
        new[0][0]=old[0][0]
        with self.assertRaises(ValueError):
            rehearsal(self.model,old,new,val,test,source_hashes=["b"*64])
    def test_new_batch_influence_budget(self):
        old,new,val,test=self.inputs()
        with self.assertRaises(ValueError):
            rehearsal(self.model,old,new,val,test,source_hashes=["b"*64],max_new_fraction=.10)
    def test_repeated_new_rows(self):
        old,new,val,test=self.inputs()
        new[0][1]=new[0][0]
        new[1][1]=new[1][0]
        with self.assertRaises(ValueError):
            rehearsal(self.model,old,new,val,test,source_hashes=["b"*64])
