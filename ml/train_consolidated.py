"""Fit and evaluate the consolidated binary classifier on its group-safe split."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)

from ml.predictor import DEFAULT_FEATURE_KEYS, MLPredictor

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "datasets" / "consolidated"
MODEL_DIR = ROOT / "ml" / "models"
REPORT_DIR = ROOT / "reports" / "consolidated_model"


def _metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_prob)) if len(set(y_true)) == 2 else None,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
    }


def train() -> dict:
    train_df = pd.read_csv(DATA_DIR / "train_features.csv")
    test_df = pd.read_csv(DATA_DIR / "test_features.csv")
    for name, frame in (("train", train_df), ("test", test_df)):
        missing = [key for key in (*DEFAULT_FEATURE_KEYS, "label", "split_group") if key not in frame]
        if missing:
            raise ValueError(f"{name} feature split is missing required columns: {missing}")
        if set(frame["label"].astype(int).unique()) != {0, 1}:
            raise ValueError(f"{name} split must contain both binary classes")
    overlap = set(train_df["split_group"]) & set(test_df["split_group"])
    if overlap:
        raise ValueError(f"Train/test contract leakage detected for {len(overlap)} split groups")

    predictor = MLPredictor()
    predictor.train(train_df)
    X_test = test_df[predictor.feature_keys].values.astype(float)
    X_scaled = predictor.scaler.transform(X_test)
    y_test = test_df["label"].values.astype(int)

    results = {}
    for model_name, estimator in (("logistic_regression", predictor.lr_model),
                                  ("random_forest", predictor.rf_model)):
        y_pred = estimator.predict(X_scaled)
        y_prob = estimator.predict_proba(X_scaled)[:, 1]
        results[model_name] = _metrics(y_test, y_pred, y_prob)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    predictor.save(str(MODEL_DIR))
    train_csv = DATA_DIR / "train_features.csv"
    data_hash = hashlib.sha256(train_csv.read_bytes()).hexdigest()
    consolidation = json.loads((DATA_DIR / "consolidation_manifest.json").read_text(encoding="utf-8"))
    metadata = {
        "model_name": "Consolidated Smart Contract Vulnerability Model",
        "recommended_model": "random_forest",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "target": "vulnerability-related condition reported by a source dataset",
        "target_is_exploitability": False,
        "features": predictor.feature_keys,
        "training_data": "datasets/consolidated/train_features.csv",
        "training_data_sha256": data_hash,
        "train_size": int(len(train_df)),
        "test_size": int(len(test_df)),
        "train_label_counts": {str(k): int(v) for k, v in train_df["label"].value_counts().items()},
        "test_label_counts": {str(k): int(v) for k, v in test_df["label"].value_counts().items()},
        "class_weight": "balanced",
        "random_state": 42,
        "evaluation": results,
        "registry_records": consolidation["registry_records"],
        "registry_records_by_dataset": consolidation["registry_records_by_dataset"],
        "supervised_eligible_unique_contracts": consolidation["supervised_eligible_unique_contracts"],
        "eligible_contracts_by_dataset": consolidation["eligible_contracts_by_dataset"],
        "conflicting_duplicate_sources_excluded": consolidation["conflicting_duplicate_sources_excluded"],
        "artifact_files": ["logistic_regression.pkl", "random_forest.pkl"],
        "notes": [
            "The final artifacts were fit on the training split only; the grouped test split was held out.",
            "Binary labels preserve source-specific semantics in the consolidated registry.",
            "The classifier does not output vulnerability categories or exploitability verdicts.",
        ],
    }
    (MODEL_DIR / "consolidated_model_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "metrics.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    _write_report(metadata, results)
    return metadata


def _write_report(metadata: dict, results: dict) -> None:
    lines = [
        "# Consolidated Model Training and Evaluation",
        "",
        f"Generated: {metadata['created_at']}",
        "",
        "## Model target",
        "",
        "The binary target is whether a source-backed contract has a vulnerability-related condition reported by its contributing dataset. Paper 1 annotations, curated findings, DAppSCAN audit findings, and SolidiFI injected bugs retain their distinct semantics in the registry. This is not a confirmed-exploitability classifier.",
        "",
        "SmartBugs Wild records remain unlabeled. SCONE confirmed exploit cases are retained in the consolidated registry but have no target Solidity source in the downloaded rows, so they cannot contribute source-code features to this model. Neither cohort was assigned fabricated feature labels.",
        "",
        "## Data and leakage control",
        "",
        f"- Consolidated source registry records: {metadata.get('registry_records', 'see datasets/consolidated/consolidation_manifest.json')}",
        f"- Registry records by source: `{metadata.get('registry_records_by_dataset', {})}`",
        f"- Unique labeled source contracts: {metadata.get('supervised_eligible_unique_contracts', 'see datasets/consolidated/consolidation_manifest.json')}",
        f"- Eligible labeled contracts by source (after deduplication; a shared source can count in multiple cohorts): `{metadata.get('eligible_contracts_by_dataset', {})}`",
        f"- Train: {metadata['train_size']} contracts; labels {metadata['train_label_counts']}",
        f"- Held-out test: {metadata['test_size']} contracts; labels {metadata['test_label_counts']}",
        f"- Training CSV SHA-256: `{metadata['training_data_sha256']}`",
        "- Byte-identical source contracts are deduplicated before splitting; train/test split groups are checked for overlap.",
        "- Conflicting binary labels on byte-identical source are excluded and retained with an exclusion reason.",
        "- Class weighting is balanced; no test examples are included in model fitting.",
        "",
        "## Held-out test results",
        "",
        "| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR | TN | FP | FN | TP |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, metric in results.items():
        cm = metric["confusion_matrix"]
        lines.append(f"| {name} | {metric['accuracy']:.3f} | {metric['precision']:.3f} | {metric['recall']:.3f} | {metric['f1']:.3f} | {metric['roc_auc']:.3f} | {metric['false_positive_rate']:.3f} | {metric['false_negative_rate']:.3f} | {cm['tn']} | {cm['fp']} | {cm['fn']} | {cm['tp']} |")
    lines += [
        "",
        "## Limitations",
        "",
        "- The training pool combines source-reported positives, audited findings, and injected bugs under one explicitly broad binary target. Label provenance is preserved so these cohorts can be evaluated separately later.",
        "- DAppSCAN, Curated, and SolidiFI contribute positive-only findings; secure negatives primarily come from Paper 1. This can create source and cohort bias despite class weighting.",
        "- No category prediction is claimed. Per-category metrics are not reported because the deployed model is binary and categories are multi-label or incompatible across datasets.",
        "- The reported test metrics measure this consolidated split and should not replace dataset-specific benchmark evaluation or the prior untouched evaluation split.",
        "- Dynamic exploit evidence and analyst verdicts are not used as labels in this one-time consolidation run.",
        "",
        "## Artifacts",
        "",
        "- `datasets/consolidated/consolidated_registry.jsonl` — all normalized records from the six datasets with preserved labels/provenance and explicit inclusion status.",
        "- `datasets/consolidated/labeled_contract_features.jsonl` — source-backed, feature-extracted contract records, including exclusions.",
        "- `datasets/consolidated/train_features.csv` and `test_features.csv` — fixed grouped split.",
        "- `ml/models/consolidated_model_metadata.json` and the existing Logistic Regression / Random Forest artifact names used by the app.",
    ]
    (REPORT_DIR / "CONSOLIDATED_MODEL_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    output = train()
    print(json.dumps(output, indent=2))
