# Dataset Integration Audit: Six Research Datasets

**Audit date:** 2026-12-02  
**Scope:** Read-only trace of downloaded data, preprocessing artifacts, static/dynamic evaluation, and the current ML artifacts. No dataset, model, application, or training-pipeline files were changed and no training or preprocessing command was run.

## Executive summary

All six research datasets are present as extracted source trees under `datasets/external/`, and all six have normalized metadata under `datasets/normalized/`. The current consolidated training pipeline uses source-backed labeled contracts from **four** datasets: Paper 1, DAppSCAN, SolidiFI, and SmartBugs Curated. SmartBugs Wild is retained as unlabeled data; SCONE-bench is retained as confirmed exploit-case metadata without target source code for feature extraction. Neither contributes ML samples.

The saved app model is binary, not vulnerability-category-classifying. Its metadata points to `datasets/consolidated/train_features.csv`; the recorded file checksum matches the current file, and the loaded estimator artifacts have eight input features, matching the consolidated trainer. The metadata does not contain hashes of the `.pkl` model files, so the binding from the metadata record to those exact model bytes is not cryptographically recorded. The feedback database currently contains zero cases and zero training examples.

There is **no verified full-dataset static evaluation or dynamic evaluation for any of the six datasets** in the current project artifacts. Three one-contract static smoke reports exist for Curated, SolidiFI, and Wild, but both analyzers are recorded as unavailable in those reports. The actual Slither and Foundry suite results are for the separate synthetic 90-contract suite. Although an earlier conversation summarized Curated scanner metrics, no corresponding validation report or evidence file is present in this workspace, so that score is not counted as verified here.

## Dataset inventory and utilization matrix

All paths below are relative to the repository root.

| Dataset | Available and local count | Preprocessed | ML training | Static evaluation | Dynamic evaluation | Current status |
| --- | --- | --- | --- | --- | --- | --- |
| Paper 1 Annotated | Yes: `datasets/external/paper1-annotated/`; 2,182 annotated rows, 2,181 `.sol` files | Yes: `normalized/paper1_annotated*.jsonl`; code-bearing CSV records | **Yes, 2,119 eligible source-backed contracts** | No verified evaluation run | No | Training source; labeled instances include both positive and negative cohort labels, some conflicts, and duplicate IDs/source code |
| DAppSCAN | Yes: `datasets/external/DAppSCAN/`; 21,458 `.sol` files in current snapshot | Yes: `dappscan.jsonl`, `dappscan_annotations.jsonl` | **Yes, 936 eligible source-backed contracts** | No verified evaluation run | No | Partial ML integration: only source contracts linked to SWC findings are labeled; bytecode-only findings remain separate |
| SolidiFI | Yes: `datasets/external/SolidiFI-benchmark/`; 1,700 source contracts and 9,369 injection records. Separate tool repository: `datasets/external/SolidiFI/` | Yes: `solidifi_benchmark.jsonl`, `solidifi_injections.jsonl` | **Yes, 343 eligible unique source-backed contracts** | No verified evaluation run | No | Partial ML integration of bug-injected contracts; labels mean injected bug, not naturally confirmed exploit |
| SCONE-bench | Yes: `datasets/external/scone-bench/`; 417 case rows | Yes: `scone_bench.jsonl`, `scone_bench_cases.jsonl` | No | No | No | Exploit-case records are preserved as metadata, but target contract source is unavailable in the dataset rows, so no source features are trained or evaluated |
| SmartBugs Wild | Yes: `datasets/external/smartbugs-wild/`; 47,398 `.sol` files | Yes: `smartbugs_wild.jsonl` | No | No verified evaluation run | No | Source contracts retained as unlabeled data; not treated as secure examples |
| SmartBugs Curated | Yes: `datasets/external/smartbugs-curated/`; 143 `.sol` files and 143 annotation records | Yes: `smartbugs_curated.jsonl` | **Yes, 143 eligible contracts** | No verified evaluation run | No | Partial ML integration as positive-only labeled data; category and line annotations are retained, but no curated secure negatives are provided |

“Static evaluation: No” means no usable full-corpus or benchmark-scored run is present. The older smoke artifacts in `reports/static_baseline/dataset_smoke/` cover one Curated contract, one SolidiFI contract, and one Wild contract each. Their JSON records mark Slither and SmartCheck `unavailable` and contain no findings. `docs/STATIC_ANALYSIS_BASELINE.md` also says no full-corpus run was attempted. Do not treat these smoke attempts as scanner evaluation.

The current 90-contract suite is explicitly synthetic and separate: `tests/solidity_vulnerability_suite/run_suite.py` evaluates those fixtures, and its manifest says the suite was not added to research training data. Its Slither/Foundry results do not establish six-dataset evaluation coverage.

## Exact locations and preprocessing artifacts

### Downloaded data

- `datasets/external/paper1-annotated/`: CSV annotation tables, embedded-code CSV, Solidity and related repository artifacts.
- `datasets/external/DAppSCAN/`: source and bytecode projects, audit/SWC artifacts, and project metadata.
- `datasets/external/SolidiFI-benchmark/`: canonical `buggy_contracts/`, BugLog injection records, and prior researchers’ tool results. The separate `datasets/external/SolidiFI/` directory is the injection tool repository, not another benchmark cohort.
- `datasets/external/scone-bench/`: benchmark CSVs and its execution framework. `dataset/scone_bench.csv` has 417 cases; `post_cutoff_12.csv` is a subset, not an extra 12 cases. The repository’s `src/` is framework/test source, not source code for each incident target.
- `datasets/external/smartbugs-wild/`: 47,398 Solidity source files. `contracts.csv.tar.gz` is a metadata archive inside this repository, not the Solidity source archive.
- `datasets/external/smartbugs-curated/`: 143 Solidity contracts, `vulnerabilities.json`, and `versions.csv`.
- `datasets/raw/` is empty. `datasets/processed/dataset.csv` is a separate legacy 62-row dataset, not one of the six downloaded research datasets.

### Normalized and consolidated data

`datasets/normalized/build_manifests.py` emits dataset-specific JSONL manifests and preserves source annotations rather than merging them into a shared ground truth. `datasets/normalized/schema.json` describes the record envelope; `create_group_splits.py` writes `group_splits.jsonl` for record-level, duplicate-aware assignments. Those general assignments are separate from the model split generated by the consolidated builder.

`ml/consolidate_datasets.py` reads the normalized manifests and source files. Its derived artifacts are:

- `datasets/consolidated/consolidated_registry.jsonl` — provenance and inclusion/exclusion reasons for records across the six sources.
- `datasets/consolidated/labeled_contract_features.jsonl` and `labeled_features.csv` — unique source-backed candidates and features.
- `datasets/consolidated/train_features.csv` and `test_features.csv` — the consolidated model split.
- `datasets/consolidated/consolidation_manifest.json` — counts, source commits, eligible cohorts, labels and split summary.

The current registry contains **84,111 records**: DAppSCAN 22,899; SolidiFI-benchmark 11,069; Paper 1 2,182; SCONE-bench 420 (417 case records plus three other normalized rows); SmartBugs Curated 143; and SmartBugs Wild 47,398. These are registry records, not ML training samples.

## Current ML training lineage

### Consolidated model used by the app

The active prediction path is `frontend/app.py` → `ml.predict.predict()` → `MLPredictor.load()` from `ml/models/`. `ml/train_consolidated.py` is the matching current training entry point. Its lineage is:

1. **Raw inputs:** dataset-specific external repositories and normalized manifests.
2. **Labeling:** source-specific label rules in `ml/consolidate_datasets.py`.
   - Paper 1 interprets supported cohort labels and `tag` annotations; unresolved/conflicting cases remain excluded.
   - DAppSCAN gets a positive label only when an SWC finding links to a readable Solidity source. Unannotated source contracts are not assigned secure labels.
   - SolidiFI gets a positive label only for canonical `buggy_contracts/` sources with linked injection records. Tool-output copies are not independent source examples.
   - SmartBugs Curated gets a positive label when vulnerability annotations exist. All 143 curated contracts are positive; the dataset does not provide a secure class.
   - SCONE exploit cases are retained as incident metadata but are excluded from code-feature training because target source is unavailable.
   - SmartBugs Wild remains unlabeled and is excluded from supervised samples.
3. **Deduplication and exclusions:** byte-identical sources are combined under content hashes. Conflicting binary labels are not forced into a single target. The manifest records 3 conflicting duplicate sources excluded.
4. **Feature extraction:** eight numeric features are used: `state_update_after_external_call`, `reentrancy_guard_present`, `external_call_present`, `uses_transfer_or_send`, `has_withdraw_function`, `has_modifier`, `function_count`, and `loc`.
5. **Target:** binary `label` only. `vulnerability_type` and original annotations remain in the corpus as provenance, but are not model inputs or targets. Label `1` means a source dataset reported a vulnerability-related condition; it does not mean confirmed exploitability. Label `0` comes from Paper 1’s supported safe/no-vulnerability cohorts.
6. **Split:** unique eligible source contracts are assigned by a deterministic hash of the source-content split group to an 80/20 train/test partition. The trainer checks that no `split_group` occurs in both partitions.
7. **Training and evaluation:** both Logistic Regression and Random Forest are fit on the training partition; the same held-out 699-contract partition evaluates both.
8. **Artifacts:** `ml/models/logistic_regression.pkl`, `random_forest.pkl`, and `consolidated_model_metadata.json`.

### Verified sample and label counts

| Source cohort | Eligible contract membership | Training membership | Held-out membership | Label semantics in model pool |
| --- | ---: | ---: | ---: | --- |
| Paper 1 Annotated | 2,119 | 1,699 | 420 | 1,522 positive and 597 negative across the deduplicated eligible cohort |
| DAppSCAN | 936 | 731 | 205 | Positive SWC-linked source examples only |
| SolidiFI-benchmark | 343 | 269 | 74 | Positive bug-injected source examples only |
| SmartBugs Curated | 143 | 111 | 32 | Positive annotated source examples only |

Dataset membership counts overlap when identical source code appears in multiple datasets, so these rows are **not additive**. The deduplicated model matrix has **3,399 contracts**: **2,700 train** (2,219 positive; 481 negative) and **699 test** (583 positive; 116 negative). It has 8 model feature columns. The consolidated feature file retains 56 distinct observed `vulnerability_type` strings, including `unmapped`; these are not 56 canonical model classes.

The current metadata says `created_at=2026-11-26T18:20:28Z`, references `datasets/consolidated/train_features.csv`, and records SHA-256 `733669a142a4540c17815844cdcb3b9f0d182de84e88f3e9fa4fd7acc86252ee`; that hash matches the current training CSV. Current pickle estimators each report eight input features, which matches this trainer and not the 25-feature legacy trainer below. The current pickle SHA-256 values are `932704367b03820370a96ff31965b54f65a6670d3b3b3129db20d80db3e8ab35` (Logistic Regression) and `66eff843ce88f3ef843c044069bcebc8f78f93526d187101208aa6c6901c20c9` (Random Forest). Because training metadata does not store artifact hashes, the fit-to-artifact association is strongly supported by the matching feature dimension and metadata, but is not cryptographically recorded in the metadata file.

`ml/feedback_store.py` can replace those same two pickle files when an analyst confirms a new example. Its base input is the consolidated training split plus active confirmed examples. The feedback database currently has zero analysis cases and zero training examples. The feedback workflow does not refresh the consolidated model metadata, so a future feedback retrain would need its own model-version/provenance record.

The model’s recorded holdout results are **not independent dataset-specific benchmark scores**: the combined test split contains all four contributing cohorts, with the same broad binary target. The reported Random Forest result is accuracy 0.835, precision 0.889, recall 0.918, F1 0.903; its confusion matrix is TN 49, FP 67, FN 48, TP 535. The result should not be presented as six-dataset validation or category-specific performance.

### Separate legacy trainer: an earlier model lineage

`ml/train.py` remains a different training path. It defaults to `datasets/processed/dataset.csv` and requires 25 features; if the CSV is absent, it calls `ml.dataset_builder.build_dataset()` over the local `contracts/` directory plus generated synthetic examples. The current `datasets/processed/dataset.csv` has 62 rows (31/31 binary labels) and does not derive from the six research datasets. `experiments/results/ml_results.json` records a legacy 49/13 train/test split and 25-feature importance list, consistent with that 62-row dataset. That run is distinct from the current consolidated app model: current pickle estimators have eight features, and the consolidated metadata references the 2,700/699 split. The legacy trainer saves to the same model filenames and could overwrite them if run; it was not run during this audit.

## Vulnerability categories and label compatibility

Original taxonomies are preserved in source annotations, but are not trained as model classes:

- Paper 1: nine category names in the normalized training cohort: arithmetic, time manipulation, unchecked low-level calls, denial of service, access control, reentrancy, bad randomness, front running, and short addresses.
- DAppSCAN: SWC-based audit categories (34 distinct SWC titles observed in normalized records); source findings and bytecode findings are separate. The bytecode cohort cannot be treated as source-code examples.
- SolidiFI: seven injected patterns: reentrancy, timestamp dependency, unhandled exceptions, unchecked send, transaction-order dependence (TOD), integer overflow/underflow, and `tx.origin` use.
- SCONE-bench: rows identify incident source, chain, block, target address and EVM version, but do not provide a per-row Solidity vulnerability category or target source in the CSV.
- SmartBugs Wild: no ground-truth vulnerability labels.
- SmartBugs Curated: 207 vulnerability annotations across 10 labels, including `other`; the 143 contracts include category and vulnerable-line annotations.

The consolidated pipeline preserves category strings and label provenance, but collapses eligible targets to binary `0/1`. This is explicitly a broad “dataset reported a vulnerability-related condition” target, not a classifier for the listed category types, not an exploitability classifier, and not a harmonized cross-source gold label. In particular, positive-only Curated, DAppSCAN and SolidiFI sources do not establish that unannotated contracts are secure.

## Dataset-specific gaps and recommended use

| Dataset | What is missing for fuller integration | Format/compiler/ground-truth considerations | Recommended role |
| --- | --- | --- | --- |
| Paper 1 Annotated | No independent external benchmark cohort in the current model; 63 rows do not become eligible source-backed labels after unresolved/conflicting/duplicate handling | Embedded-code CSV and cohort/tag labels; 2,182 rows are annotation instances, not unique contracts. No top-level license found; honor upstream source licenses. | Primary labeled ML development cohort; preserve original categories and line annotations; hold out a contract-hash group for independent evaluation. |
| DAppSCAN | No project static evaluation against its SWC ground truth; only 936 SWC-linked source examples enter ML | 21,458 `.sol` paths in the current snapshot, mixed source/bytecode and audit formats, heterogeneous compiler versions; no top-level license, individual projects may differ. 493 bytecode SWC findings remain separate from source-linked findings. | Source-only audit evaluation after SWC-to-tool taxonomy mapping; keep bytecode as its own cohort; include licensing review. |
| SolidiFI | No current analyzer evaluation against injection-line ground truth, despite precomputed upstream tool result files; only 343 unique source contracts enter ML | BugLog CSV rows identify injected type and location; 9,369 injections are not 9,369 independent contracts or natural exploits. Seven categories and heterogeneous compiler versions. | Controlled static-analyzer benchmark and selected dynamic-test generation. Keep injected bugs labeled as injected. |
| SCONE-bench | No source retrieval, local fork tests, transaction replay, or dynamic result mapping in this project | 417 current cases (405 in the cited older snapshot); chain/block/address metadata. 408 chain/address pairs; `evm_version` may be blank. Target source and transaction dependencies must be recovered at the historical chain/block. Apache-2.0 per README. | Dynamic exploit validation after exact contract/source and historical state retrieval; independent exploit-case evaluation, not source-code ML training until code is available. |
| SmartBugs Wild | No labels or category ground truth; it cannot currently support supervised evaluation or binary negatives | 47,398 Solidity sources, heterogeneous pragmas, and a separate address metadata archive. License exists in repository; compiler/dependency coverage varies. | Unlabeled static-scan corpus, operational coverage, or carefully scoped unsupervised research. Never count unreported cases as secure. |
| SmartBugs Curated | No secure counterpart set and no verified current static benchmark run | 143 contracts, 207 annotations, 222 vulnerable-line references, `versions.csv`; mostly older Solidity versions require compiler selection per fixture. Apache-2.0. | Small category/line-level benchmark for static analyzer validation; keep out of training for a clean benchmark score. |

## Prioritized integration roadmap

1. **Freeze lineage and splits.** Add hashes for each final pickle and feature schema to model metadata; retain current split IDs. Do not overwrite the current artifacts while the audit is in review.
2. **Build per-dataset evaluation adapters.** Keep source labels and annotations in separate cohorts. Report contract-level and finding/line-level metrics only where the source has corresponding ground truth. Map taxonomy aliases explicitly and report unmapped labels.
3. **Establish independent static benchmarks.** Start with Curated category/line annotations and SolidiFI injected lines; then add source-linked DAppSCAN SWC findings. Pin each compiler version and record skipped contracts and reasons. Run Wild separately as unlabeled scanner coverage only.
4. **Make ML evaluations dataset-separated.** Use Paper 1 for labeled development; evaluate on held-out Curated, DAppSCAN, or SolidiFI cohorts separately, with duplicate-source hashes grouped across all splits. Do not use the current mixed test split as an independent external benchmark.
5. **Prepare SCONE dynamic replay.** Resolve exact bytecode/source, chain, block and transaction dependencies; fork/replay with a compatible local EVM; preserve exploit evidence. Keep SCONE cases separate from source-only labels.
6. **Keep synthetic fixtures separate.** Use the 90 vulnerable/secure synthetic contracts as controlled regression tests, not as a substitute for the six real-world/research datasets.

## Evidence and code references

- Dataset inventory, commits, counts, labels, licenses, normalized schema and duplicate checks: `datasets/DATASET_AUDIT_REPORT.md`; `datasets/normalized/schema.json`; `datasets/normalized/worktree_integrity.json`.
- Six dataset manifest enumeration and source-specific manifest generation: `datasets/normalized/build_manifests.py`.
- Duplicate-safe normalized split assignments: `datasets/normalized/create_group_splits.py` and `datasets/normalized/group_splits.jsonl`.
- Source-code/annotation joins, label semantics, conflicts, feature matrix and consolidated splits: `ml/consolidate_datasets.py`.
- Current trainer, split-overlap check, feature count, source CSV hash and output metadata: `ml/train_consolidated.py`; `ml/models/consolidated_model_metadata.json`; `datasets/consolidated/consolidation_manifest.json`; `reports/consolidated_model/metrics.json`.
- Current prediction artifact loading: `ml/predict.py`, `ml/predictor.py`, and `frontend/app.py` (`run_analysis`).
- Legacy 25-feature path: `ml/train.py`, `ml/dataset_builder.py`, `datasets/processed/dataset.csv`, and `experiments/results/ml_results.json`.
- No usable full-corpus static evaluation: `docs/STATIC_ANALYSIS_BASELINE.md` and the three `reports/static_baseline/dataset_smoke/*.json` files.
- Synthetic-only static and dynamic evaluation: `tests/solidity_vulnerability_suite/run_suite.py`, `tests/solidity_vulnerability_suite/dynamic/run_dynamic_tests.py`, and `tests/solidity_vulnerability_suite/results/dynamic_validation_report.md`.

## Audit conclusion

The project has downloaded, extracted, and normalized all six research datasets. The current consolidated binary ML model uses **four of six** datasets for labeled source-code training and a combined held-out split; it does not train on SCONE or Wild. The current evidence does **not** show static or dynamic evaluation across the six datasets. Therefore, dataset availability and normalized integration are complete, while benchmark-specific static evaluation, dynamic exploit replay, and independent dataset-separated ML evaluation remain unfinished.
