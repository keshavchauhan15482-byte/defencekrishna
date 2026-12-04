# GeNIS V2 source-native forecast: completed development evidence

The official public scenario archive was acquired and verified, then evaluated
in [run 47373748539](https://github.com/keshavchauhan15482-byte/defencekrishna/actions/runs/47373748539)
at `db3b76b9b499d8cbd4b58c20ccc8c42c7aa6a670`. Archive SHA256:
`8a56adc70d4400786b774012c69af1d5264d6733986d5a6d5d500e66b57cf246`. The exact numeric report from that job is preserved
in genis_scenario_report.json; genis_scenario_summary.json is a derived summary.
The archive itself is NOT committed.

Within-scenario chronological 60/20/20 splits with 120-second embargo,
80-second history, 10/20/30/40-second targets, training-only scaling,
validation-only ridge/blend selection and matched persistence baseline.
The scenarios share underlying captures. No independent-campaign qualification,
attack recall, incident prediction, pre-compromise warning or deployment claim.

| Horizon | Learned normalized MSE | Persistence MSE | Relative reduction |
|---|---:|---:|---:|
| 10s | 1.903654 | 1.126119 | -69.05% |
| 20s | 0.717031 | 1.250641 | 42.67% |
| 30s | 1.089047 | 1.683251 | 35.30% |
| 40s | 1.036792 | 2.159140 | 51.98% |

Scenario-macro overall reduction: 23.68%.
7/8 scenario means improved. Scenario 3 failed; the 10-second horizon
is worse in aggregate. Do not hide that failure or select a new model using
these final results. Counts are 1038 / 325 / 350 train / validation /
final nonoverlapping sequences, not independent incidents. Similar training and
validation results for scenarios 1, 3 and 4 further illustrate shared lineage.

Next qualification requires verified source-capture lineage, distinct reserved
campaigns, clean incident onset and authorized collector receipt times, and a
pre-registered paired campaign comparison. The separate capture-file experiment
had only six training examples and did not fit. Repartitioning the already
inspected scenario final data does not create a new independent test.
Production Garuda models remain unchanged. A4/A5 are unqualified.
