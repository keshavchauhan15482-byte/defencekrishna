# Vishnu V1 release decision register

Source: Vishnu AI PRD v1.0 pp. 6, 14–16. This is a staged, additive
development release, not an approved production or partner pilot.
No live database schema, existing active models, firewall rules or production
service routes are changed. No paid provider or persistent cloud resource
is provisioned.

| Gate | Current evidence / release condition |
| --- | --- |
| A1 | Real Qwen local three-question smoke passed. Frozen 120-question synthetic diagnostic pending; independent human review, >=95% per language and zero fabricated citations required. |
| A2 | Signed, expiring L2 fixture-review queue only; 1,000 local requests covering normal, retry, expiry and wrong tenant, with exact effect reconciliation. New rehearsal must pass. Production delegation remains disabled. |
| A3 | Tenant-bound login RLS and authenticated dashboard-to-PostgreSQL tests passed in disposable staging (47381548115); exports/background jobs and independent reviewer sign-off not certified. |
| A4 | Held-out family >=90% recall and <=1% FPR; >=50 independent incidents and 1,000 benign windows per family; insufficient eligible evidence. Do not transfer archive research metrics. |
| A5 | Paired 95% campaign interval, risk over matched history and state over persistence; independent added-value gate not met. |
| A6 | Genesis signed offline challenger and in-memory rollback tested. Fresh reserve, protected cohorts, positive lower confidence bound and timed bundle restore remain required. |
| A7 | No 30-day partner shadow pilot has taken place. >=99% eligible heartbeat intervals and every staged outage detected remain targets. |

## Local routine scope

The only permitted L2 action is to group a reviewed synthetic fixture receipt
into a local ticket. A trusted reviewer public key is pinned at construction;
the signed grant binds tenant, actor, expiry, exact action and ticket budget.
Requests are checked before and after entering a transaction. Duplicate
evidence produces one ticket; exact retries return its existing receipt.
Conflicting reuse of grant/request IDs, cross-tenant scope and expired
approvals are denied. No action route is exposed. Signer identity and
revocation need independent production provisioning. The SQLite queue is
not a tamper-proof external audit log. This is not a production approval
service.

## Deployment sequence and stop conditions

1. Preserve the existing Render database before expiry and independently
   verify recovery; do not repurpose its owner credentials.
2. Provision dedicated tenant database logins, private account and database
   map configuration, an approved synthetic ingestion source and local LLM
   runtime. Run migration only after DBA review. Existing public relay
   is global and cannot establish tenant ownership.
3. Keep dashboard loopback-only until production HTTPS identity, revocation,
   rate limits, credential rotation and operational review are complete.
4. Configure the optional one-shot briefing runner under a private host
   scheduler. Outbound delivery is not configured; do not claim sent alerts.
5. Freeze acceptance evidence, obtain named partner/operator consent, record
   exact scope, rollback and escalation owners. No L3 or critical actions.
6. Stop delegated operations for a cross-tenant disclosure, unauthorized
   effect, audit gap or service disruption. Require independent review before
   expansion.

A green CI establishes the tested implementation only. Never mark any
unmeasured PRD acceptance gate as passed.
