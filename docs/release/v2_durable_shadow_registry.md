# Krishna 2.0 durable offline model lifecycle

The existing reviewed-cohort logistic rehearsal can now register its numeric
candidate and exact evaluation report in a local transactional registry.
Only a REVIEW_CANDIDATE with the existing sample gate and score-restoration
checks may be selected. Registry selection is shadow-only, not a production
promotion. The incumbent is immutable, source and feature contracts are checked,
and the pointer changes atomically with a versioned audit entry. Stale
compare-and-swap versions, cross-scope artifacts and corrupt records are rejected.

A five-test rehearsal uses the existing synthetic cohort recipe to fit the
candidate, persist it, reopen the registry, score, and restore the incumbent
bit-for-bit. This establishes local restart/rollback behavior, not independent
forecasting performance or a real production rollback. The caller supplies a
trusted local tenant context; SQLite is not a tenant authentication boundary,
and report hashes are not signatures or proof of label provenance.

No new dataset, production DB migration, active model, network policy or
deployment route is introduced. No paid infrastructure.
