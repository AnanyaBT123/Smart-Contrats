# Consolidated Corpus Audit

Generated: 2026-12-13T15:36:49.610143+00:00

## Integrity: documented claims vs. files on disk

| Check | Claimed | Actual | Status |
|---|---:|---:|---|
| jsonl eligible rows | 3399 | 3767 | mismatch |
| train rows | 2700 | 2999 | mismatch |
| test rows | 699 | 768 | mismatch |
| train_features.csv rows | 2700 | 2999 | mismatch |
| test_features.csv rows | 699 | 768 | mismatch |
| training CSV SHA-256 | `733669a142a4…` | `5ac03778350b…` | mismatch |
| saved model random_forest.pkl SHA-256 | `66eff843ce88…` | `66eff843ce88…` | match |
| saved model logistic_regression.pkl SHA-256 | `932704367b03…` | `932704367b03…` | match |
| split_group overlap claimed by audit | 0 | 95 | mismatch |

## Split rule compliance

- Eligible rows whose `split` contradicts the hash rule of their own `split_group`: 1217 of 3767
- `split_group` values present on both sides of the split: 95
- Crossing rows by dataset: `{'DAppSCAN': 303, 'smartbugs-curated': 2, 'paper1-annotated': 5}`

The shipped split is not group-safe under the rule it documents, so metrics measured on it
include related-source leakage. Repaired split below applies the rule directly to the
consolidated group identity.

## Repaired split

- Train 2982 {'1': 2497, '0': 485}
- Test 785 {'1': 673, '0': 112}
- split_group overlap 0, content hash overlap 0

## Shipped models

| Split | Model | Accuracy | Balanced acc. | MCC | Precision | Recall | F1 | ROC-AUC |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| shipped | logistic_regression | 0.151042 | 0.5 | 0.0 | 0.0 | 0.0 | 0.0 | 0.428648 |
| shipped | random_forest | 0.848958 | 0.5 | 0.0 | 0.848958 | 1.0 | 0.91831 | 0.565078 |
| repaired | logistic_regression | 0.142675 | 0.5 | 0.0 | 0.0 | 0.0 | 0.0 | 0.407683 |
| repaired | random_forest | 0.857325 | 0.5 | 0.0 | 0.857325 | 1.0 | 0.923182 | 0.606778 |
| repaired | majority 'always vulnerable' | 0.857325 | 0.5 | 0.0 | 0.857325 | 1.0 | 0.923182 | n/a |

A model that predicts 'vulnerable' for every contract scores F1 0.923182 on this test set because 673 of 785 labels are positive. Read F1 alongside balanced accuracy, MCC and ROC-AUC.

## Candidate retrain on repaired split

| Model | Accuracy | Balanced acc. | MCC | Precision | Recall | F1 | ROC-AUC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| logistic_regression | 0.698089 | 0.671348 | 0.25299 | 0.920849 | 0.708767 | 0.801008 | 0.719931 | 71 | 41 | 196 | 477 |
| random_forest | 0.848408 | 0.66226 | 0.344888 | 0.902616 | 0.922734 | 0.912564 | 0.796659 | 45 | 67 | 52 | 621 |

Random Forest F1 bootstrap 95% interval: [0.896345, 0.928163] (mean 0.912582).
Split-salt sensitivity over 20 alternate hash salts: F1 0.888527–0.922837 (median 0.911945), ROC-AUC 0.729553–0.834505.

## Per-dataset (repaired test split, candidate model)

| Dataset | n | Accuracy | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| DAppSCAN | 197 | 0.923858 | 1.0 | 0.923858 | 0.960422 |
| SolidiFI-benchmark | 82 | 0.987805 | 1.0 | 0.987805 | 0.993865 |
| paper1-annotated | 431 | 0.781903 | 0.81337 | 0.915361 | 0.861357 |
| scone-bench | 75 | 0.88 | 1.0 | 0.88 | 0.93617 |
| smartbugs-curated | 29 | 0.931034 | 1.0 | 0.931034 | 0.964286 |

## Leave-one-dataset-out (candidate model)

| Held-out dataset | n | Positive | Accuracy | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| DAppSCAN | 197 | 197 | 0.736041 | 1.0 | 0.736041 | 0.847953 |
| SolidiFI-benchmark | 82 | 82 | 0.987805 | 1.0 | 0.987805 | 0.993865 |
| paper1-annotated | - | - | - | - | - | train side lacks one class |
| scone-bench | 75 | 75 | 0.88 | 1.0 | 0.88 | 0.93617 |
| smartbugs-curated | 29 | 29 | 0.827586 | 1.0 | 0.827586 | 0.90566 |

- Precision/ROC-AUC are undefined or optimistic when the held-out cohort has no negatives.

## Category tagger (grouped split)

- Train 2167 / test 589 rows, 41 categories at threshold 0.2
- Micro precision 0.6857, recall 0.6342, F1 0.659
- Macro precision 0.2328, recall 0.1934, F1 0.2029
- Absence of a category tag in the source annotations is not a reliable negative; per-category recall is a lower bound.

## Static analyzer comparison

- Evaluated rows 710, rows without readable source 75
- Accuracy 0.619718, precision 0.834694, recall 0.683946, F1 0.751838
- Regex heuristics are a weak baseline, not a Slither-grade detector; findings are not vulnerability verdicts.
