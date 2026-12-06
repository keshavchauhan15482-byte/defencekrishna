# V123 risk-only qualification path

The deployed host-v6 candidate support audit failed: 39/39 accepted negative
histories were classified positive and there were no clean-history future
positive examples in that reused holdout. Do not activate it.

V123 independent external PASS is **state-transition forecasting only**. Its
frozen model has no validated risk or stage head. The new offline candidate
trainer does not require stage labels and never activates either output.

## Actual training inputs still required

The bundled IDS2018 labelled graphs use the older 21-feature contract and
schedule-assisted weak labels. The CICAPT recovered attack-step candidate
timeline is not independently reviewed complete benign/malicious interval
coverage. Neither satisfies this clean-history risk-only experiment.

For each independently reviewed campaign, supply an original or audited
prepared PCAP and an annotation JSON with matching capture SHA-256, campaign
ID and reviewed half-open UTC intervals. Each interval requires a binary
label and evidence reference. Do not turn absent annotations into benign
labels. Hashes bind bytes but do not authenticate reviewer claims.

The split manifest contains train, validation and test arrays of objects
with campaign_id, family, raw_source_path, raw_source_sha256,
annotation_path, annotation_sha256, labels_reviewed (true), review_reference.
Paths resolve relative to the manifest. Declare backbone_development_source_sha256
from v116/summary.json and all exposed_source_sha256/exposed_campaign_ids
from prior experiments. The V116 development captures and V123 external
captures are excluded from final test even if omitted from exposed declarations.

Run:
```sh
python -m garuda_v3.v123_risk_only --manifest /path/to/reviewed-split.json --output /path/to/new-risk-run --seeds 42 43 44
```

The trainer extracts 34-feature service graphs directly from hash-checked
PCAPs, uses nonoverlapping 80s clean histories plus 40s futures, preserves
unknown targets, freezes the state backbone and fits only risk parameters.
It freezes validation-selected thresholds for all seeds before reading the
final PCAPs. It reports each horizon and the any-horizon alert separately,
including coverage, abstentions, accepted-negative FPR and all-positive
recall. The gate requires at least 30 positive and 300 negative supported
examples, >=80% recall/coverage and <=1% accepted-negative FPR, per family
and horizon, across all seeds. These sample counts are not independent
incident counts. A missing clean-history campaign blocks qualification.

No trained candidate, improved accuracy or live attack-risk output is
claimed until reviewed input data is supplied and the experiment actually runs.
The CI fixtures only exercise code mechanics.
