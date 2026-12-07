"""Existing real historical graph and trained checkpoint: no generated traffic."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from garuda_v3.garuda_advisory_bridge import GarudaAdvisoryBridge,existing_archive_audit,sha
from garuda_v3.inference import ForecastService
from garuda_v3.vishnu_advisory_admin import AdvisoryAdmin,AdvisoryPolicy,canonical

CHECKPOINT=Path(__file__).resolve().parents[1]/"artifacts"/"calibrated_host_v6"

class ActualArchiveBridgeTests(unittest.TestCase):
    def test_actual_state_and_historical_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=existing_archive_audit(CHECKPOINT,Path(tmp)/"audit.db")
        self.assertEqual(r["model_sha256"],hashlib.sha256((CHECKPOINT/"gnn_lstm.npz").read_bytes()).hexdigest())
        self.assertEqual(r["historical_graph_sha256"],sha((CHECKPOINT/"replay.json").read_bytes()))
        self.assertEqual(len(r["state"]["trajectory"]),4)
        self.assertFalse(r["state"]["live"])
        self.assertEqual(r["admin_result"]["reason"],"HISTORICAL_SOURCE_NOT_LIVE")
        self.assertFalse(r["production_authorized"])
        print(json.dumps(r,sort_keys=True))
    def test_archived_bytes_cannot_be_relabelled_live(self):
        model=ForecastService(CHECKPOINT)
        collector=Ed25519PrivateKey.generate();producer=Ed25519PrivateKey.generate()
        policy=AdvisoryPolicy("archive-audit","v1",producer.public_key(),frozenset({model.model_hash}),"malicious_flow")
        with tempfile.TemporaryDirectory() as tmp:
            admin=AdvisoryAdmin(Path(tmp)/"audit.db",[policy])
            bridge=GarudaAdvisoryBridge(CHECKPOINT,admin,policy.tenant,collector.public_key(),producer)
            raw=(CHECKPOINT/"replay.json").read_bytes();graph=json.loads(raw)
            graph_raw=canonical({k:graph[k] for k in ("schema","mode","window_seconds","times","x","adj","mask")})
            m=dict(schema="garuda-collector-attestation-v1",tenant=policy.tenant,source_class="live",
                capture_sha256=sha(raw),graph_sha256=sha(graph_raw),cutoff=graph["times"][-1]+graph["window_seconds"])
            sig=collector.sign(canonical(m)).hex()
            self.assertEqual(bridge.review_graph(graph_raw,m,sig)["reason"],"STALE_OR_FUTURE_CAPTURE")
            self.assertEqual(bridge.review_graph(graph_raw+b" ",m,sig)["reason"],"INVALID_OBSERVATION")
            self.assertEqual(bridge.review_graph(graph_raw,m,producer.sign(canonical(m)).hex())["reason"],"INVALID_COLLECTOR_SIGNATURE")
