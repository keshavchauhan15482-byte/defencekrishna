# Vishnu V1 release decision register

Source: Vishnu AI PRD v1.0 pp. 6, 14–16. This is a staged, additive
development release, not an approved production or partner pilot.
No live database schema, existing active models, firewall rules or production
service routes are changed. No paid provider or persistent cloud resource
is provisioned.

| Gate | Current evidence / release condition |
| --- | --- |
| A1 | Real Qwen local three-question smoke passed. Frozen 120-question synthetic diagnostic FAILED (21/120: en 8/40, hi 5/40, hinglish 8/40; zero unauthorized outputs); independent human review, >=95% per language and zero fabricated citations required. |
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

## Failed model and next candidate
Run 47381548115, job 145210750964: Qwen2.5:0.5b accuracy 17.5% overall,
English 20%, Hindi 12.5%, Hinglish 20%. A1 and synthetic accuracy gate failed.
Do not deploy as a conversational engine. The exact cases digest was
d7967513474dc6fd667ba5220dca25e83c3df8f799b54a3c43044bf57170502b.
The replacement candidate uses explicit semantic routing definitions and
Qwen2.5:1.5b, with only receipt IDs exposed to the planner and exact server
citation validation. Rerunning the same questions is development regression,
not independent acceptance. A separate blinded human-reviewed set is required.
The CLI service refuses model opt-in unless VISHNU_EXPERIMENTAL_LLM=1 is set.
No model is approved for production. Superseded staging jobs cancel on a new
commit to avoid serial download queues.

## Qwen 1.5B development diagnostic
Run 47384889425: 38/120 correct (English 15/40, Hindi 9/40, Hinglish 14/40),
zero unauthorized outputs, 62 unavailable. Gate FAILED. In particular all
15 briefing and 15 changes questions were unavailable. The earlier dual-field
LLM planner was unnecessarily responsible for both intent and receipt.
The replacement classifier returns only an intent; the server derives the
receipt from the selected case or explicit verified ID. Unknown or conflicting
explicit IDs are refused before model inference. No source records or selected
IDs are passed to the model; only the question. Same 1.5B model and existing
120-question set are retained. This is development regression, not independent
qualification. No new network dataset acquisition. Model remains experimental.

## Integrated correction workspace
The existing local CorrectionJournal now has authenticated POST-only request
and independent review paths, CSRF checks, fresh citation digest verification,
and a tenant-scoped history panel. The private VISHNU_CORRECTION_JOURNAL
path enables the optional local journal. Original receipts are not overwritten
and disputes do not retrain models or approve execution. Three WSGI integration
tests cover the workflow, isolation, stale evidence and CSRF. Production
authentication and durable PostgreSQL corrections remain unqualified.

## 1.5B intent-only result and scope-verification challenger
Run 47387148126 completed with 80/120 correct (English 32/40, Hindi 21/40,
Hinglish 27/40), zero unavailable and zero unauthorized outputs. However
only 7/30 unsupported questions were correctly refused. The synthetic gate
and independent A1 remain FAILED. The next candidate makes a second bounded
local scope verification call for the proposed interpretation, with no
evidence, tools or source identifiers supplied except the operator question.
Its rejection can only withhold an answer. Invalid verification is counted
as unavailable, not a correct refusal. Same model and same 120 questions;
this is development regression only, and no production LLM is approved.

## Signed GENESIS and durable registry integration
Krishna PR #140 merged after 441 regressions passed. The explicit
run_and_register adapter links signed offline learning, completed ledger job,
numeric candidate/evidence storage and restart-safe rollback. The registry
must match the trusted tenant. A qualifying candidate is registered but never
selected automatically. A failed registration may be retried from the
completed job. No active production model changes, external dataset download,
or new paid resource. Integration tests verify persistent registration,
idempotent replay, unchanged incumbent, restart rollback and scope rejection.

## GENESIS integration regression correction
Run 47485266525 had 529 passing tests and one failure: the inherited synthetic
final cohort was shifted above the validation threshold and correctly rejected.
The integration test now uses the registry's already tested lower-offset positive
control, and separately asserts that the original shifted cohort is rejected
without a registry write. No threshold, training algorithm, or acceptance rule
has been weakened. Both paths require re-verification before merge.

## Two-stage language experiment rejected
Run 47485266544, job 145565338524: actual Qwen inference produced 55/120
correct (45.83%) versus the preceding single-pass 80/120 (66.67%). Zero
unauthorized outputs is not evidence of language qualification. Per-language
results 25/40, 15/40, 15/40; p95 12.33, 13.35, 12.13 seconds respectively.
Both accuracy and latency are below PRD requirements. Restore the previous
single-pass experimental classifier and its original tests, not a production
model approval. The separate authorization service is unchanged and never
uses the LLM to grant authority. Do not claim either diagnostic as independent
human-reviewed evidence. The GENESIS regression correction is included with
unchanged acceptance thresholds. No new network dataset.
