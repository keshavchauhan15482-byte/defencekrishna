# Krishna 2.0: foundation tranche

This additive branch does not replace the active model bundle, existing response
authorization, production dashboard, or deployed gateway. Sarthi PR is separate.

| Workstream | Implemented in this tranche | Remaining acceptance criteria |
|---|---|---|
| Garuda | Matched, masked, campaign-macro state-rollout comparison per 10/20/30/40s horizon; offline residual uncertainty bands | Train and freeze temporal GNN/Transformer challengers; fresh campaign evaluation; incremental risk benefit over equal-history models; verified lead time; fresh authorized telemetry |
| Krishna | Offline logistic challenger with disjoint declared campaign IDs, train-only scaler, validation-only threshold and final comparison; descriptive feature-drift diagnostics | Independently reviewed labels and provenance, drift monitoring, continual-learning replay, poisoning controls, model registry, rollback rehearsal, fresh multi-seed qualification |
| Arjuna | Existing policy behavior deliberately unchanged | Authorized staging gateway integration, rate-limit/API regression and availability checks |
| Sudarshan | Existing authorization behavior deliberately unchanged | Recovery and scoped isolation rehearsal; independent assessment |
| Digital twin | Declared service dependency availability scenario | Tenant-bound inventory, observed topology, dashboard, validated impact model |
| Pilot | Read-only observation gate for timestamp ordering, freshness, support, audit, recovery and tenant isolation | Source authenticated by runtime; measured uptime; backup/restore; independent security review |

Run focused tests from repository root:
```sh
python -m pytest garuda_v3/tests/test_v2_foundation.py garuda_v3/tests/test_v2_reliability.py -q
```

Tests use synthetic fixtures only. Identifiers do not certify independent data
provenance; fixture results must not be used as detection or forecasting evidence.
The learning candidate is a research diagnostic, not the active GNN or an
automatic rule/model publisher. The service twin models availability dependencies,
not real network traffic. Pilot flags must come from verified evidence before
any readiness statement. No new permissions or enforcement paths are introduced.

## Release gates

- Reserve untouched independent sources before training; record hashes, split IDs,
  feature contracts, model versions and thresholds.
- Report recall and false positive rate separately per relevant campaign/family;
  target >=90% recall and <=1% FPR, with uncertainty and adequate independent events.
- Compare learned rollouts with persistence and history-only risk heads on matched
  examples; do not interpret a state MSE gain as an early-warning guarantee.
- Keep unsupported telemetry advisory and retain existing authorization.
- Record backup/restore, data retention and tenant-isolation evidence before pilot.
- Verify current cloud database backup and expiry before any storage migration.
- No claim of always-on free hosting, universal zero-day defense or pilot certification.

## Temporal-attention challenger

A small trainable CPU attention pool (not a full Transformer) uses eight historical graph windows, observed directed-edge weighted feature means and train-only normalization to predict four future pooled states. It compares three seeds against persistence and uses validation-only selection; the active GraphSAGE/LSTM remains unchanged. Run the two synthetic smoke tests:

```sh
python -m pytest garuda_v3/tests/test_v2_temporal_attention.py -q
```

For an archived research diagnostic, provide compatible graph NPZs sharing one valid sampling cadence and a predeclared development/test manifest with a 12-window or larger embargo:

```sh
python -m garuda_v3.v2_attention_experiment --graphs dev.npz held_out.npz --manifest split.json --output attention_report.json
```

The report hashes inputs, records the actual cadence and forecast horizons, and records per-seed state MSE and validation-selected architecture. It does not certify fresh source independence, incremental threat-risk utility, verified pre-compromise lead time or live deployment. No genuine performance result is claimed until the runner is executed on suitable archived sources. A full temporal Transformer, fresh independent campaigns, authenticated external telemetry and production learning-memory promotion and rollback tests remain outstanding.

## Offline model lifecycle

The supervised logistic challenger can optionally export its fitted coefficients, scaler and threshold as a non-executable JSON numeric artifact bound to the declared feature contract and source hashes. Artifact integrity is checked before scoring. An in-memory rollback rehearsal checks whether the incumbent's original scores are restored. Hash integrity does not establish label authenticity or prevent all data poisoning, and this rehearsal never changes a deployed model. Production approval, reviewed training sources and rollback remain separate release gates.

## Follow-up validation lifecycle and relay capacity

The archived attention experiment now emits an explicit PASS/REJECTED gate, separate from CI success; the known 60-second CICAPT diagnostic failed all three final seed comparisons and must not replace the incumbent. The reviewed offline replay-learning rehearsal rejects cross-cohort exact duplicates, conflicting labels, campaign overlap and repeated new vectors; new reviewed rows may occupy no more than 25% of the training set. It exports a candidate numeric artifact and checks incumbent restoration. This is a partial poisoning safeguard, not proof of label authenticity or autonomous learning.

The Render relay bounds simultaneous per-process connections to 32 by default, sets a 15-second socket inactivity timeout and closes excess connections without creating another worker. Existing authentication, sensor quotas, route policies and containment authorization are unchanged. This does not provide distributed rate limiting or guarantee service availability under attack.

### Mac-independent operation boundary

Cloud inference already runs on Render for authenticated, compatible graph exports. An independent network owner must still provide genuine packet-derived observations. The existing sensor_runner is a POSIX implementation and can be tested on an authorized Linux host with Python 3.12, tcpdump, the compatible checkpoint, private sensor credentials, and an explicitly permitted interface. Linux compatibility has not been exercised on a real sensor in this change. No Mac, Linux host or external network is provisioned here; no replay is labeled live. A managed HTTP host does not supply arbitrary client network packet telemetry.

### Release verification

Run `python -m pytest garuda_v3/tests/test_v2_continual_rehearsal.py -q` and `python -m unittest discover -s tests -p 'test_render_live_relay.py' -v`. Full integration CI also runs these tests. Fresh independent campaigns, validated production learning, authorized packet input, real tenant-specific staging integrations, and independent security review remain externally gated.

## Support-aware forecast stabilization experiment

The archived Phase 2 test was already exposed and is now development-only. This follow-up diagnoses whether training-only feature support and residual limits, followed by validation-only selection of correction strength and support coverage, reduce the attention model's state-error regression. Unfamiliar histories fall back to state persistence, never an invented attack probability. The raw attention scores remain in the report, along with stabilized MSE, learned coverage and explicit gate. No new independent holdout is claimed; the experiment is not eligible for runtime promotion regardless of its result. The existing release model remains unchanged.
