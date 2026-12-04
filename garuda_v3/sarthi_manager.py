"""Sarthi v1: deterministic, non-enforcing approval policy.

Only routine read-only review actions are eligible. This module never calls an
executor, publishes a rule, modifies learning memory, or changes authorization.
Inputs must originate in the authenticated server's existing response pipeline.
"""
from time import perf_counter_ns

POLICY_VERSION = "sarthi-v1"
ROUTINE_ACTIONS = frozenset({"record_evidence", "advisory_notification", "queue_review"})
PRIVILEGED_ACTIONS = frozenset({"containment", "lockdown", "publish_rule", "promote_model", "approve_threat_memory"})

def decide(action, *, supported=False, alert=False, reviewed_match=False):
    """Return an auditable recommendation; no authorization token is issued."""
    started = perf_counter_ns()
    if not isinstance(action, str) or action not in ROUTINE_ACTIONS | PRIVILEGED_ACTIONS:
        outcome, reason = "DENY", "UNKNOWN_ACTION"
    elif any(type(value) is not bool for value in (supported, alert, reviewed_match)):
        outcome, reason = "DENY", "INVALID_CONTEXT"
    elif action in PRIVILEGED_ACTIONS:
        outcome, reason = "REVIEW_REQUIRED", "EXISTING_AUTHORIZATION_REQUIRED"
    elif action == "record_evidence":
        outcome, reason = "AUTO_APPROVE", "NON_ENFORCING_AUDIT"
    elif not supported:
        outcome, reason = "REVIEW_REQUIRED", "SUPPORT_NOT_ESTABLISHED"
    elif not (alert or reviewed_match):
        outcome, reason = "DENY", "NO_REVIEW_SIGNAL"
    else:
        outcome, reason = "AUTO_APPROVE", "PREAUTHORIZED_ADVISORY"
    return {
        "policy_version": POLICY_VERSION,
        "action": action if isinstance(action, str) and action in ROUTINE_ACTIONS | PRIVILEGED_ACTIONS else "unknown",
        "decision": outcome,
        "reason": reason,
        "execution_authorized": False,
        "decision_ms": round((perf_counter_ns() - started) / 1e6, 3),
    }

def assess_signal(*, supported, alert, reviewed_match):
    """Summarize routine action decisions for an existing response audit event."""
    context = dict(supported=supported, alert=alert, reviewed_match=reviewed_match)
    return {
        "mode": "ADVISORY_ONLY",
        "policy_version": POLICY_VERSION,
        "decisions": [decide(action, **context) for action in
                      ("record_evidence", "advisory_notification", "queue_review", "containment", "approve_threat_memory")],
    }
