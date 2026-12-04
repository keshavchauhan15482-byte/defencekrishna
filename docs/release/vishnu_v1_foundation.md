# Vishnu AI V1 — evidence-reader foundation

Source: Vishnu AI PRD 1.0 (4 Dec 2026), especially pp. 1, 3–6, 11–12, 14–15.
This additive development branch does not deploy an LLM, UI, database migration,
or execution endpoint. It does not modify Garuda training, Sarthi, production
policy, or existing deployments.

The initial adapter consumes the existing bounded server-recorded synthetic
fixture receipt projection, not a real customer incident feed. A trusted caller
must construct the authenticated principal and separately authorized source grant;
these are not authentication credentials or proof of tenant ownership. The
existing shared viewer-token relay is not a tenant identity provider. Do not
expose this adapter as a public tenant API until authenticated identity and
storage-level isolation are integrated and reviewed.

Implemented: read-only L0 policy verdict, immutable short-lived tenant-scoped
view, citation recheck, exact receipt reference, explicit unknown approver and
policy version, three-language deterministic record explanation (labelled
RECORD_VIEWER_NO_LLM), timestamped briefing snapshot, separate telemetry health
and synthetic pattern revisions. Snapshot counts cover at most 12 receipts in
the preceding 30 minutes, NOT daily totals. Packet risk is deliberately withheld.
No model, pattern, policy or action can be promoted through this module.

Run: python -m unittest garuda_v3.tests.test_vishnu_v1 -v

Remaining gates: production identity and PostgreSQL tenant-scoped source records,
durable corrections and audit trail, authenticated console UI, approved LLM
provider and numeric/citation validation, daily jobs and quiet hours, independent
witness for Pramaan, supervised Genesis integration and fresh model evidence.
A1 120-question human-reviewed multilingual benchmark, A2 1,000 routine requests,
A3 end-to-end isolation, A4/A5 forecasting, A6 learning and A7 30-day pilot
remain unqualified. No claim of complete PRD delivery or autonomous authority.

## Local correction journal
PRD pp. 5, 11 and 15: typed correction request against an exact evidence digest,
atomic request + audit insert, idempotent key scoped by tenant, source access
rechecked on every read. A correction stays AWAITING_REVIEW and does not change
source evidence or train a model. The SQLite journal is a development rehearsal,
not PostgreSQL or an independently tamper-evident audit store. No public route.
The reader still uses caller-supplied trusted identity, not production auth.
Six focused tests cover persistence, duplicate requests, atomic rollback,
isolation, role checks and invalid/stale input. Reviewer approval and supersession,
retention, audit anchoring and real source integration remain pending.

## Pramaan cryptographic primitives (local only)
PRD p. 9: canonical typed forecast record, random 256-bit salt, SHA-256 commitment,
Ed25519 signature and signing key fingerprint. Verify against supplied public key
and check a separately signed witness commitment with a distinct key. Missing
or invalid receipts fail verification. A valid witness signature does NOT
establish independent time or verified incident outcomes; all early-warning
and precompromise claims remain false. No external witness or key registry is
provisioned, no live integration, no secret keys committed. Five synthetic
tests cover tampering, wrong key, same-key witness, abstention and horizon expiry.
External trusted clock, event registration, clean-history matching, uncertainty
and independent review are pending.

## Independent correction disposition (local)
A distinct reviewer can accept or reject a dispute against the exact evidence
digest. Review is atomic with its audit event, replay-safe and tenant-scoped.
Acceptance flags source refresh as required; it never overwrites the source,
invent a corrected fact, promote a model, or authorize execution. Superseding
a source record still requires an independently verified replacement and real
production identity. Four additional tests cover review, isolation, changed
source and atomic rollback.

Source snapshot age and forecast expiry are now rechecked at briefing/citation
time, not only at reader construction. Two regression tests cover expiry inside
the reader lifetime. Telemetry status remains a bounded shadow snapshot, not a
current risk score.

## Typed answer contract and case context
A prospective language planner can select only a fixed read-only intent and an
existing receipt ID from a bounded redacted packet. The server rejects arbitrary
facts, action types, fabricated citations, silent case changes and identity
changes. All displayed counts and citations are assembled from authorized records;
fallback remains explicitly RECORD_VIEWER_NO_LLM. Seven tests cover scope,
freshness, hallucinated IDs and claims, and context binding. No actual provider
call, arbitrary question understanding, production authentication or external
processing authorization is implemented. A1 remains unqualified.

## Local natural-language adapter and workspace
Vishnu now has a server-rendered responsive operator workspace and an optional
Ollama planner at a fixed loopback address. The model receives bounded redacted
records and returns typed intent/receipt selection; the server renders the facts.
No provider download or hosted inference is performed. No actual model quality
or A1 benchmark is claimed. The renderer has no listener by itself.

## Authenticated local workspace and PostgreSQL contract
The local WSGI server binds only 127.0.0.1 and validates server-owned identities,
strong random-token hashes, host/origin, bounded requests and CSRF for optional
model questions. It is not public HTTPS authentication. Configure a private
VISHNU_ACCOUNTS_FILE JSON mapping login to tenant, role, token_sha256; use a
private VISHNU_DATABASE_MAP_FILE JSON (tenant -> restricted PostgreSQL URL). The explicit SQL migration creates a separate
forced-RLS snapshot table, not a copy of the existing global feed. The reader
rejects privileged or owner roles and reads only a fresh tenant-scoped snapshot
inside a read-only transaction. A DBA must review and apply migration, provision
least-privilege roles and authorize ingestion before deployment. No live DB was
modified. No tenant identity can be inferred from the existing viewer token.

## Genesis and external Pramaan integration
Genesis freezes the incumbent and four cohort digests in an Ed25519-approved,
tenant-scoped expiring job manifest. A local SQLite job ledger prevents duplicate
training and retains failed attempts. The existing actual offline rehearsal
trains a challenger and checks rollback; bounded rows/features and <=25% reviewed
new rows apply. Reviewer key trust and cohort provenance must be established
outside the job. No live model write or promotion authority.

Pramaan supports FreeTSA RFC3161 via fixed HTTPS endpoints, 2026-12-04 published
certificate SHA256 pins, bounded responses, OpenSSL verification of nonce-bound
query and exact signed commitment digest. Only a digest is sent externally.
A separate CI smoke uses synthetic data only. See https://freetsa.org/index_en.php.
A verified timestamp establishes commitment existence, not independent incident
provenance, early warning or production qualification. Provider trust/retention
review and operational clock calibration remain required.

## Separate staging validation
The additional workflow provisions an ephemeral PostgreSQL 16 service, checks
real RLS and owner-role rejection, obtains one external timestamp over a
synthetic salted commitment, and attempts three multilingual questions through
a CPU-local Ollama model. The model tag and container digest are logged; tag
selection is not a frozen production model release. These jobs never access
the live database or user telemetry. Set OLLAMA_NO_CLOUD=1 and disable remote
model routing before local use. Three question results are a smoke test, not
the 120-question A1 benchmark. Free service availability is not guaranteed.

## Post-inference freshness and staging evidence
At head 82c0d35, full integration run 47379187869 passed (489 tests, 6 skipped,
32 subtests). Separate staging run 47379188074 verified three disposable
PostgreSQL tests and a real RFC3161 synthetic commitment at 2026-12-04 16:43:57 UTC.
The local model smoke was still running when these results were recorded.
The dashboard now reacquires authorized evidence after inference, assembles
fresh counts, withholds changed selected records and falls back to the
explicit record viewer on model failure. Four regression cases and a real
loopback HTTP-to-PostgreSQL test were added. No production database change.

## Tenant-bound database login hardening
The earlier shared login / set_config RLS design is superseded. Each tenant
requires a separately provisioned restricted database login whose name is
vishnu_r_ plus the first 48 hex digits of SHA256(tenant). RLS uses session_user,
not a mutable tenant variable. The application validates both configured username
and actual session/current user, rejects a shared DSN, and refuses unmapped
tenants. The disposable test changes the old GUC to another tenant and checks
that rows do not cross scope. The DBA must separately manage least-privilege
role grants and independently review privilege inheritance. Compromise of the
entire server is outside this isolation claim. No production migration applied.

## Expanded multilingual diagnostic
Prior staging run 47379188074 verified Qwen2.5:0.5b (397 MB, model ID
a8b0c5157701) on three approval questions in English, Hindi and Hinglish.
Full integration 47379822991 passed 493 tests. The next diagnostic freezes
120 synthetic questions (40/language; six supported read-only intents and
10 unsupported questions per language). It reports exact intent, receipt
grounding, refusals, unavailable calls and p95 latency. Explicit unsupported
plans are distinguished from transport failures. A 95% accuracy per-language
synthetic gate is reported; no human A1 or production qualification is claimed.
The fixture set was authored during development and is not a blind human set.

## Proactive source-health and daily briefing rehearsal
Implements durable local source-health state transitions with a configured
tenant owner, repeat suppression, out-of-order rejection, routine quiet hours
in the organisation timezone, high-priority telemetry-health exceptions and
owner acknowledgements. Captures at most one bounded daily snapshot after
the configured local hour; old briefings are explicitly historical, not daily
incident totals or live scores. Seven-day briefing retention and 30-day routine
alert retention are applied on tick; unresolved high-priority alerts remain.
Six tests cover transitions, restart, quiet hours, historical briefings, scope
and time ordering. No scheduler, outbound delivery, real incident feed or
production database is activated. An authenticated host must call tick with
fresh authorized snapshots, and operationally review the alert queue.

## Proactive workspace and one-shot scheduler adapter
The optional private VISHNU_PROACTIVE_CONFIG_FILE contains journal_path and a
policies list (tenant, owner, timezone_name, briefing_hour, quiet_start,
quiet_end). It must refer to a private local journal directory and an existing
authorized account. The dashboard displays only its own tenant's pending
health alerts and explicitly historical briefing. Acknowledgement is POST,
CSRF-checked, owner-only, independent of LLM availability. No enforcement.
An authorized host can invoke python -m garuda_v3.vishnu_tick once per
scheduled interval using the same private account and database-map files.
Source failures record unavailable health, not zero incidents. No scheduler
has been installed, no delivery channel configured, and no public deployment.
Three integration tests exercise scheduler, dashboard and acknowledgement.
