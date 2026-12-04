"""V2 pilot observation gates. Reports only, never enables enforcement."""
from math import isfinite

def pilot_observation(*, now, captured_at, received_at, source_authorized,
                      contract_supported, audit_integrity, recovery_rehearsed,
                      tenant_isolation_verified, max_age_seconds=30):
    flags=(source_authorized, contract_supported, audit_integrity,
           recovery_rehearsed, tenant_isolation_verified)
    if any(type(v) is not bool for v in flags):
        raise ValueError("Explicit boolean evidence flags required")
    times=(now,captured_at,received_at,max_age_seconds)
    if any(type(t) not in (int,float) or not isfinite(t) for t in times):
        raise ValueError("Finite timestamp inputs required")
    if not 0 < max_age_seconds <= 300:
        raise ValueError("Invalid freshness budget")
    ordered = 0 <= captured_at <= received_at <= now
    age = now-captured_at if ordered else None
    fresh = ordered and age <= max_age_seconds
    checks=dict(timestamp_order=ordered, fresh=fresh, source_authorized=source_authorized,
                contract_supported=contract_supported, audit_integrity=audit_integrity,
                recovery_rehearsed=recovery_rehearsed, tenant_isolation_verified=tenant_isolation_verified)
    return dict(status="OBSERVATION_GATES_PASS" if all(checks.values()) else "NOT_READY",
                checks=checks, capture_age_seconds=age,
                enforcement_authorized=False,
                scope="Caller-supplied pilot observations; not independent verification or uptime certification")
