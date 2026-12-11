import unittest
from garuda_v3.sarthi_manager import decide, assess_signal, PRIVILEGED_ACTIONS

class SarthiManagerTest(unittest.TestCase):
    def test_routine_audit(self):
        self.assertEqual(decide("record_evidence")["decision"], "AUTO_APPROVE")

    def test_supported_alert(self):
        for action in ("advisory_notification", "queue_review"):
            self.assertEqual(decide(action, supported=True, alert=True)["decision"], "AUTO_APPROVE")

    def test_unsupported_alert(self):
        self.assertEqual(decide("queue_review", alert=True)["decision"], "REVIEW_REQUIRED")

    def test_no_signal(self):
        self.assertEqual(decide("advisory_notification", supported=True)["decision"], "DENY")

    def test_privileged_never_auto_approved(self):
        for action in PRIVILEGED_ACTIONS:
            result = decide(action, supported=True, alert=True, reviewed_match=True)
            self.assertEqual(result["decision"], "REVIEW_REQUIRED")
            self.assertIs(result["execution_authorized"], False)

    def test_invalid_context(self):
        self.assertEqual(decide("record_evidence", supported="true")["decision"], "DENY")
        self.assertEqual(decide([], supported=True)["decision"], "DENY")

    def test_unknown_action(self):
        self.assertEqual(decide("execute_anything")["decision"], "DENY")

    def test_event_summary_non_enforcing(self):
        result = assess_signal(supported=True, alert=True, reviewed_match=False)
        self.assertEqual(result["mode"], "ADVISORY_ONLY")
        self.assertEqual(len(result["decisions"]), 5)
        self.assertTrue(all(not item["execution_authorized"] for item in result["decisions"]))
        self.assertTrue(all(item["decision_ms"] >= 0 for item in result["decisions"]))

if __name__ == "__main__":
    unittest.main()
