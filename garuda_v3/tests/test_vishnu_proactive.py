import tempfile
import unittest
from datetime import datetime,timezone
from pathlib import Path
from garuda_v3.vishnu_v1 import Principal,SourceGrant,VishnuReader
from garuda_v3.vishnu_proactive import BriefingPolicy,ProactiveJournal
from garuda_v3.tests.test_vishnu_v1 import NOW,feed

class ProactiveTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.path=Path(t.name)/"proactive.db"
        self.p=Principal("org-a","owner","analyst")
        self.policy=BriefingPolicy("org-a","owner","UTC",9,22,7)
        self.j=ProactiveJournal(self.path,[self.policy,BriefingPolicy("org-b","owner","UTC")])
        self.now=datetime(2026,12,4,10,tzinfo=timezone.utc).timestamp()
    def reader(self,now,p=None,healthy=False,missing=False):
        p=p or self.p
        f=feed()
        f["fixture_receipts"]["observed_at"]=now
        f["fixture_receipts"]["events"][0]["observed_at"]=now-4
        f["pattern_memory"]["observed_at"]=now
        if missing:f={}
        if healthy:f.update(gap=False,state="near_live",sensor_status={"state":"processing"},
            events=[{"supported":True,"cutoff_epoch_seconds":now-1,"trajectory":[{"horizon_seconds":s,"malicious_flow_probability":.4} for s in (10,20,30,40)]}])
        return VishnuReader(p,SourceGrant(p.tenant,"synthetic_fixture_only",now+60),f,now=now)
    def test_duplicate_transition_and_restart(self):
        r=self.reader(self.now)
        first=self.j.tick(r,self.p,now=self.now)
        self.assertEqual(len(first),1)
        self.assertEqual(first[0]["priority"],"HIGH")
        self.assertFalse(first[0]["delivery_confirmed"])
        self.j=ProactiveJournal(self.path,[self.policy])
        self.assertEqual(self.j.tick(r,self.p,now=self.now),first)
        t=self.now+1;r=self.reader(t,healthy=True)
        alerts=self.j.tick(r,self.p,now=t)
        self.assertEqual(len(alerts),2)
        self.assertEqual(alerts[1]["priority"],"ROUTINE")
    def test_quiet_hours_and_high_priority(self):
        t=datetime(2026,12,4,23,tzinfo=timezone.utc).timestamp()
        r=self.reader(t,missing=True)
        a=self.j.tick(r,self.p,now=t)
        self.assertEqual(len(a),1)
        self.assertEqual(a[0]["channel"],"telemetry")
        t+=8*3600
        self.assertEqual(len(self.j.pending(self.reader(t,missing=True),self.p,now=t)),3)
    def test_daily_brief_once_and_historical(self):
        r=self.reader(self.now)
        self.j.tick(r,self.p,now=self.now)
        t=self.now+3600;r=self.reader(t,missing=True)
        self.j.tick(r,self.p,now=t)
        b=self.j.latest_briefing(r,self.p,now=t)
        self.assertEqual(b["visible_receipt_count"],1)
        self.assertIsNone(b["daily_total"])
        self.assertTrue(b["historical_snapshot"])
        self.assertEqual(b["snapshot_age_seconds"],3600)
    def test_owner_ack_and_tenant_scope(self):
        r=self.reader(self.now);a=self.j.tick(r,self.p,now=self.now)[0]
        other=Principal("org-b","owner","analyst");rr=self.reader(self.now,p=other)
        self.assertEqual(self.j.pending(rr,other,now=self.now),[])
        with self.assertRaises(PermissionError):self.j.acknowledge(rr,other,a["id"],now=self.now)
        auditor=Principal("org-a","audit","auditor");ar=self.reader(self.now,p=auditor)
        with self.assertRaises(PermissionError):self.j.tick(ar,auditor,now=self.now)
        self.j.acknowledge(r,self.p,a["id"],now=self.now)
        self.assertEqual(self.j.pending(r,self.p,now=self.now),[])
    def test_out_of_order_and_same_time_conflict(self):
        self.j.tick(self.reader(self.now),self.p,now=self.now)
        with self.assertRaises(ValueError):self.j.tick(self.reader(self.now,healthy=True),self.p,now=self.now)
        with self.assertRaises(ValueError):self.j.tick(self.reader(self.now-1),self.p,now=self.now-1)
    def test_timezone_quiet_policy(self):
        p=BriefingPolicy("org-a","owner","Asia/Kolkata",9,22,7)
        t=datetime(2026,12,4,18,tzinfo=timezone.utc).timestamp()
        self.assertTrue(p.quiet(t))
        self.assertFalse(p.quiet(t+8*3600))
