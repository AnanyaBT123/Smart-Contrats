# Architecture

## Detection pipeline

`ml/predict.py: predict(path)` is the entry point for a new contract:

1. `feature_extraction/extractor.py` — `extract_features_from_source` returns the 42 keys in `MODEL_FEATURE_KEYS` (structure, interaction, and construct-level vulnerability patterns).
2. `ml/predictor.py` — Random Forest / Logistic Regression over those keys. The trained feature order is persisted in `ml/models/model_features.json` and restored by `MLPredictor.load`; never assume `DEFAULT_FEATURE_KEYS` matches a saved scaler.
3. `static_analysis/pattern_rules.py` — rule layer derived from SWC classes (101, 104, 105/106, 107, 112, 113, 114, 116, 120, 128). Returns category tags with confidence and evidence; tags at >= 0.6 are high confidence and make `pattern_label` positive on their own.
4. `ml/category_classifier.py` — dataset-trained multi-label candidate tags, merged under the rule tags.

`predict()` returns `predicted_label` (ML only, kept for the e2e contract), `pattern_label`, `pattern_findings`, `verdict` (vulnerable if either fires) and the merged `predicted_vulnerability_categories`.

## Data

- `datasets/consolidated/` — the research corpus, built by `python -m ml.consolidate_datasets`. Group-safe split by `split_group`; `train_features.csv` / `test_features.csv`.
- `datasets/testing/` — held-out evaluation set (`heldout_contracts.csv` + `manifest.json`), built by `python -m ml.build_heldout_dataset` from the 90-contract synthetic suite and the root contracts. Its manifest asserts zero content-hash overlap with the corpus; never merge it into training.

## Verification

- `python -m pytest -q -p no:cacheprovider` — full suite (`tests/test_ml.py`, `tests/test_heldout.py`, `tests/test_e2e.py`, ...).
- `python -m ml.nightly_qa --hours 8 --interval 1800` — repeated suite + held-out check, one JSON record per cycle in `reports/nightly/history.jsonl`, fails when recall or specificity on held-out drops below 0.90.
- `python -m ml.audit_consolidated --out reports/audit_<date>` — leakage, LODO, saved-model and static audits (checkpointed, `--resume`).
