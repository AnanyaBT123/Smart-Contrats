# ML Data Leakage Audit

> This report audits the original binary classifier. The separate category candidate model was added later and is documented in `ml/CATEGORY_MODEL.md`; its category scores are not covered by the metrics below.

## Finding

The current evaluation is reproducible for the saved mixed split, but it is **not a scientifically independent source/project generalization estimate**. Exact source hashes were grouped and do not cross the split. However, content-normalized duplicate source files and DAppSCAN project folders do cross it. The reported mixed-set score should therefore be treated as an internal holdout result with residual leakage risk, not an unbiased estimate of performance on unseen contracts, projects, or datasets.

## Split and sample trace

- Training set: 2,982 unique source hashes (2,497 positive, 485 negative).
- Holdout: 785 unique source hashes (673 positive, 112 negative).
- Samples originate from Paper 1, DAppSCAN, SolidiFI, SCONE and SmartBugs Curated; membership overlaps when the same source is present in multiple datasets.
- The split groups content-normalized duplicates and DAppSCAN project folders via `split_group`; `train_features.csv` and `test_features.csv` have zero exact hash or `split_group` overlap (pinned by `tests/test_ml.py::test_consolidated_split_is_group_disjoint`).
- Actual assignment: `int(SHA256(split_group)[:8], 16) % 10 < 2` is test; otherwise train (roughly 80/20, deterministic).
- Metadata field `random_state=42` is **not** used by this hash split; it governs model estimator seeds / is recorded metadata.
- The stored training CSV hash matches model metadata.

| Source membership | Train samples | Train positive / negative | Holdout samples | Holdout positive / negative |
|---|---:|---:|---:|---:|
| paper1-annotated | 1688 | 1203 / 485 | 431 | 319 / 112 |
| DAppSCAN | 739 | 739 / 0 | 197 | 197 / 0 |
| SolidiFI-benchmark | 261 | 261 / 0 | 82 | 82 / 0 |
| smartbugs-curated | 114 | 114 / 0 | 29 | 29 / 0 |
| scone-bench | 293 | 293 / 0 | 75 | 75 / 0 |

Counts are source memberships and overlap; they must not be summed as disjoint partition totals. The combined eligible feature set contains 3,767 unique labeled source hashes.

## Duplicate and grouping audit

| Check | Result | Interpretation |
|---|---:|---|
| Exact source hash train/test overlap | 0 | No byte-identical contract was assigned to both splits. |
| `split_group` overlap | 0 | Builder grouped exact source hashes; no direct group overlap. |
| Source code hash mismatches among retrieved files | 0 | Source bytes reproduced every stored hash for successfully retrieved sources. |
| Source files not retrievable from local checkout | 17 | DAppSCAN 17; omitted from source-level duplicate verification, but their feature rows remain in saved data. |
| Comment/whitespace-insensitive normalized duplicate groups crossing split | 6 | Confirmed residual source duplication; 12 contracts in these groups. |
| DAppSCAN project folders | 606 | 90 folders contain contracts in both train and holdout. |
| Original source split-group identifiers crossing | 0 | No crossing in the preserved `original_split_group` fields; this does not prevent project-level overlap. |

### Confirmed normalized duplicate families

- Two Paper 1 records have identical Solidity token streams after comments and whitespace are removed.
- One SmartBugs Curated source appears in two vulnerability-category paths under the same address and landed on opposite sides.
- Three DAppSCAN contract files are normalized-identical across cross-split audit/project paths (six contracts total).
- Exact file-by-file paths and split membership are in `ML_EVALUATION_SUMMARY.json`.

The normalization retains identifiers, literals, and token order; it only discards comments and formatting. These are confirmed source-equivalent duplicates under that normalization. The DAppSCAN folder grouping treats the directory directly under `contracts/` as an audit/project cohort; it is a conservative project proxy.

A char 5-gram TF-IDF cosine screen at 0.95 found 113 candidate train/test pairs across the 3,382 retrievable contracts (110 were not exact normalized matches; 112 share at least one dataset membership). Common imported libraries/templates inflate this measure. These remain **unconfirmed** near-copy candidates and are not counted as proven clones without a manual source-family check.

## Label and feature leakage

- The model consumes exactly eight numeric source-derived features. `label`, `vulnerability_type`, content hash, split, and dataset membership are excluded from the selected feature matrix.
- Feature extraction reads only the contract source; scaler fitting occurs on the training frame. No holdout labels or statistics are fed into model training.
- The saved model artifacts and input feature order match the metadata; the training CSV checksum matches its recorded checksum.
- Residual risk: three positive-only cohorts (DAppSCAN, SolidiFI, Curated) supply no secure negatives, while Paper 1 supplies all 597 negatives. Source/cohort/style artifacts can therefore correlate with the target. Exact source hash splitting does not isolate data-source or project identity.
- Heuristic features such as source length, function count, modifiers, and external-call patterns may encode coding style or common templates. That is source/cohort confounding, not direct target-column leakage.

## Impact on reported metrics

The stored Random Forest mixed-holdout result reproduces: **accuracy 0.835, precision 0.889, recall 0.918, F1 0.903, ROC-AUC 0.808** (TN 49, FP 67, FN 48, TP 535). Logistic Regression also reproduces. These figures describe the deterministic mixed split only.

The normalized duplicates and same-project overlap can make the estimate optimistic because related source has already appeared in training. The extent cannot be validly quantified by deleting those rows from the old predictions: the model was trained with their counterparts. A valid impact estimate requires retraining under deduplicated, project-grouped separation, which this audit intentionally does not do. The positive-only source cohorts also make source-specific precision/FPR unavailable.

## Reproducibility and limits

See machine-readable `ML_EVALUATION_SUMMARY.json` for sample membership, hashes, source-wise metrics, duplicate paths, and category counts. Dataset files, labels, saved models, application code and the 90-contract suite were not changed.
