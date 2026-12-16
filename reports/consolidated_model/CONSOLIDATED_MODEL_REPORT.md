# Consolidated Model Training and Evaluation

Generated: 2026-12-14T16:53:59.672354+00:00

## Model target

The binary target is whether a source-backed contract has a vulnerability-related condition reported by its contributing dataset. Paper 1 annotations, curated findings, DAppSCAN audit findings, and SolidiFI injected bugs retain their distinct semantics in the registry. This is not a confirmed-exploitability classifier.

SmartBugs Wild records remain unlabeled. SCONE confirmed exploit cases are retained in the consolidated registry but have no target Solidity source in the downloaded rows, so they cannot contribute source-code features to this model. Neither cohort was assigned fabricated feature labels.

## Data and leakage control

- Consolidated source registry records: 84111
- Registry records by source: `{'DAppSCAN': 22899, 'SolidiFI-benchmark': 11069, 'paper1-annotated': 2182, 'scone-bench': 420, 'smartbugs-curated': 143, 'smartbugs-wild': 47398}`
- Unique labeled source contracts: 3767
- Eligible labeled contracts by source (after deduplication; a shared source can count in multiple cohorts): `{'DAppSCAN': 936, 'SolidiFI-benchmark': 343, 'paper1-annotated': 2119, 'scone-bench': 368, 'smartbugs-curated': 143}`
- Train: 2982 contracts; labels {'1': 2497, '0': 485}
- Held-out test: 785 contracts; labels {'1': 673, '0': 112}
- Training CSV SHA-256: `0c3cd6b7c8afd2bb646afcda031ee30da5f525669e11444e2d5bb8a65e17d317`
- Byte-identical source contracts are deduplicated before splitting; train/test split groups are checked for overlap.
- Conflicting binary labels on byte-identical source are excluded and retained with an exclusion reason.
- Class weighting is balanced; no test examples are included in model fitting.

## Held-out test results

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| logistic_regression | 0.785 | 0.974 | 0.770 | 0.860 | 0.899 | 0.125 | 0.230 | 98 | 14 | 155 | 518 |
| random_forest | 0.916 | 0.944 | 0.958 | 0.951 | 0.916 | 0.339 | 0.042 | 74 | 38 | 28 | 645 |

## Limitations

- The training pool combines source-reported positives, audited findings, and injected bugs under one explicitly broad binary target. Label provenance is preserved so these cohorts can be evaluated separately later.
- DAppSCAN, Curated, and SolidiFI contribute positive-only findings; secure negatives primarily come from Paper 1. This can create source and cohort bias despite class weighting.
- No category prediction is claimed. Per-category metrics are not reported because the deployed model is binary and categories are multi-label or incompatible across datasets.
- The reported test metrics measure this consolidated split and should not replace dataset-specific benchmark evaluation or the prior untouched evaluation split.
- Dynamic exploit evidence and analyst verdicts are not used as labels in this one-time consolidation run.

## Artifacts

- `datasets/consolidated/consolidated_registry.jsonl` — all normalized records from the six datasets with preserved labels/provenance and explicit inclusion status.
- `datasets/consolidated/labeled_contract_features.jsonl` — source-backed, feature-extracted contract records, including exclusions.
- `datasets/consolidated/train_features.csv` and `test_features.csv` — fixed grouped split.
- `ml/models/consolidated_model_metadata.json` and the existing Logistic Regression / Random Forest artifact names used by the app.
