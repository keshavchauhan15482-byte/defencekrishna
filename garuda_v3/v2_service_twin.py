"""Read-only service dependency twin for authorized, declared inventory.

Uses operator-supplied service aliases, not discovered hosts. Simulates service
availability and recovery assumptions only; no packet IO or policy changes.
"""
from collections import deque

def availability_scenario(dependencies, observed_unavailable=(), *, max_services=500):
    if not isinstance(dependencies, dict) or not 0 < len(dependencies) <= max_services:
        raise ValueError("Bounded declared inventory required")
    names = set(dependencies)
    if any(not isinstance(n,str) or not n.strip() or len(n)>100 for n in names):
        raise ValueError("Invalid service alias")
    reverse = {n:set() for n in names}
    for service, requires in dependencies.items():
        if not isinstance(requires,(list,tuple)) or any(not isinstance(r,str) or r not in names for r in requires):
            raise ValueError("Dependencies must be declared service aliases")
        for required in requires:
            reverse[required].add(service)
    if not isinstance(observed_unavailable,(list,tuple,set,frozenset)):
        raise ValueError("Expected a collection of service aliases")
    if any(not isinstance(n,str) or n not in names for n in observed_unavailable):
        raise ValueError("Unknown unavailable service")
    direct = set(observed_unavailable)
    affected = set(direct)
    queue = deque(direct)
    while queue:
        for dependent in reverse[queue.popleft()]:
            if dependent not in affected:
                affected.add(dependent)
                queue.append(dependent)
    return dict(scope="operator-declared all-required dependency scenario; not measured availability",
                total_services=len(names), directly_unavailable=sorted(direct),
                dependent_services=sorted(affected-direct),
                not_flagged=sorted(names-affected),
                potentially_affected_fraction=len(affected)/len(names),
                execution_authorized=False)
