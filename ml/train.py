"""
Train ML models for smart contract vulnerability detection.

Models: Logistic Regression, Random Forest
Metrics: accuracy, precision, recall, F1, confusion matrix, FPR, FNR
Saves models to ml/models/ and results to experiments/results/ml_results.json
"""

import os
import sys
import json
import logging
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd
import joblib
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_validate
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
    classification_report,
)
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

RANDOM_SEED = 42
TEST_SIZE = 0.2
CV_FOLDS = 5

FEATURE_COLUMNS = [
    "external_calls_count",
    "state_changes_after_call",
    "has_reentrancy_guard",
    "uses_transfer_or_send",
    "uses_low_level_call",
    "checks_effects_interactions",
    "recursive_call_depth",
    "eth_balance_checks",
    "modifier_count",
    "function_count",
    "payable_function_count",
    "require_statements",
    "assert_statements",
    "emit_events",
    "contract_line_count",
    "state_variable_count",
    "mapping_count",
    "timestamp_dependency",
    "tx_origin_usage",
    "selfdestruct_present",
    "delegatecall_present",
    "integer_overflow_risk",
    "unchecked_return_value",
    "access_control_present",
    "withdrawal_pattern",
]


# ---------------------------------------------------------------------------
# Model definitions
# ---------------------------------------------------------------------------

def _build_models() -> dict:
    """Return a dict of {model_name: sklearn Pipeline}."""
    lr = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(
            class_weight="balanced",
            random_state=RANDOM_SEED,
            max_iter=1000,
            solver="lbfgs",
        )),
    ])
    rf = Pipeline([
        ("clf", RandomForestClassifier(
            n_estimators=200,
            class_weight="balanced",
            random_state=RANDOM_SEED,
            max_depth=10,
            min_samples_split=2,
            n_jobs=-1,
        )),
    ])
    return {
        "logistic_regression": lr,
        "random_forest": rf,
    }


# ---------------------------------------------------------------------------
# Evaluation helper
# ---------------------------------------------------------------------------

def evaluate_model(model, X_test: np.ndarray, y_test: np.ndarray, model_name: str) -> dict:
    """
    Evaluate a fitted model on the test set.

    Returns a dict with accuracy, precision, recall, f1, AUC-ROC,
    confusion_matrix, FPR, FNR, and a full classification_report string.
    """
    y_pred = model.predict(X_test)

    # Probability scores for AUC-ROC (use predict_proba if available)
    try:
        y_prob = model.predict_proba(X_test)[:, 1]
        auc = float(roc_auc_score(y_test, y_prob))
    except Exception:
        auc = None

    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel() if cm.size == 4 else (0, 0, 0, 0)

    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    result = {
        "model_name": model_name,
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred, zero_division=0)),
        "recall": float(recall_score(y_test, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_test, y_pred, zero_division=0)),
        "auc_roc": auc,
        "confusion_matrix": {
            "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        },
        "fpr": fpr,
        "fnr": fnr,
        "classification_report": classification_report(
            y_test, y_pred,
            target_names=["secure", "vulnerable"],
            zero_division=0,
        ),
    }
    logger.info(
        "[%s] Acc=%.3f Prec=%.3f Rec=%.3f F1=%.3f FPR=%.3f FNR=%.3f AUC=%s",
        model_name,
        result["accuracy"], result["precision"], result["recall"],
        result["f1_score"], fpr, fnr,
        f"{auc:.3f}" if auc is not None else "N/A",
    )
    return result


def _cross_validate_model(model, X: np.ndarray, y: np.ndarray, model_name: str) -> dict:
    """Run stratified k-fold cross-validation, return mean/std metrics."""
    cv = StratifiedKFold(n_splits=CV_FOLDS, shuffle=True, random_state=RANDOM_SEED)
    scoring = ["accuracy", "precision", "recall", "f1"]
    cv_results = cross_validate(
        model, X, y,
        cv=cv,
        scoring=scoring,
        return_train_score=False,
        n_jobs=-1,
    )
    summary = {}
    for metric in scoring:
        vals = cv_results[f"test_{metric}"]
        summary[f"cv_{metric}_mean"] = float(np.mean(vals))
        summary[f"cv_{metric}_std"] = float(np.std(vals))
    logger.info(
        "[%s] CV(%d-fold): Acc=%.3f±%.3f F1=%.3f±%.3f",
        model_name, CV_FOLDS,
        summary["cv_accuracy_mean"], summary["cv_accuracy_std"],
        summary["cv_f1_mean"], summary["cv_f1_std"],
    )
    return summary


# ---------------------------------------------------------------------------
# Feature importance
# ---------------------------------------------------------------------------

def _get_feature_importance(model, feature_names: list) -> Optional[dict]:
    """Extract feature importances from a fitted pipeline if available."""
    try:
        clf = model.named_steps.get("clf", model)
        if hasattr(clf, "feature_importances_"):
            importances = clf.feature_importances_
        elif hasattr(clf, "coef_"):
            importances = np.abs(clf.coef_[0])
        else:
            return None
        return {
            feat: float(imp)
            for feat, imp in sorted(
                zip(feature_names, importances),
                key=lambda x: x[1],
                reverse=True,
            )
        }
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Main training function
# ---------------------------------------------------------------------------

def load_dataset(dataset_path: str) -> pd.DataFrame:
    """Load and return dataset from CSV file."""
    return pd.read_csv(dataset_path)


def train_models(
    dataset_path: str,
    models_dir: str,
    random_seed: int = RANDOM_SEED,
) -> dict:
    """
    Load dataset, train all models, evaluate, save models and results.

    Returns a dict of evaluation results keyed by model name.
    """
    logger.info("Loading dataset from: %s", dataset_path)
    df = pd.read_csv(dataset_path)

    # Validate feature columns
    missing = [c for c in FEATURE_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"Dataset is missing feature columns: {missing}")
    if "label" not in df.columns:
        raise ValueError("Dataset is missing 'label' column")

    X = df[FEATURE_COLUMNS].values.astype(float)
    y = df["label"].values.astype(int)

    logger.info(
        "Dataset: %d samples  |  Vulnerable: %d  |  Secure: %d",
        len(df), int(y.sum()), int((y == 0).sum()),
    )

    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=TEST_SIZE,
        stratify=y,
        random_state=random_seed,
    )
    logger.info("Train: %d  |  Test: %d", len(X_train), len(X_test))

    os.makedirs(models_dir, exist_ok=True)

    models = _build_models()
    all_results = {}

    for model_name, model in models.items():
        logger.info("=== Training: %s ===", model_name)

        # Cross-validation on training set
        cv_summary = _cross_validate_model(model, X_train, y_train, model_name)

        # Fit on full training set
        model.fit(X_train, y_train)

        # Test-set evaluation
        test_metrics = evaluate_model(model, X_test, y_test, model_name)

        # Feature importances
        fi = _get_feature_importance(model, FEATURE_COLUMNS)

        result = {
            **test_metrics,
            **cv_summary,
            "feature_importance": fi,
            "train_size": int(len(X_train)),
            "test_size": int(len(X_test)),
            "cv_folds": CV_FOLDS,
            "feature_columns": FEATURE_COLUMNS,
        }
        all_results[model_name] = result

        # Save model
        model_path = os.path.join(models_dir, f"{model_name}.pkl")
        joblib.dump(model, model_path)
        logger.info("Model saved: %s", model_path)

    return all_results


# ---------------------------------------------------------------------------
# Save results
# ---------------------------------------------------------------------------

def save_results(results: dict, output_path: str) -> None:
    """Serialise results dict to JSON, creating parent dirs as needed."""
    out_dir = os.path.dirname(output_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    # Strip non-serialisable objects (classification_report is a string, fine)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, default=str)
    logger.info("Results saved to: %s", output_path)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Train smart-contract vulnerability models")
    parser.add_argument(
        "--dataset",
        default=str(_ROOT / "datasets" / "processed" / "dataset.csv"),
        help="Path to dataset CSV",
    )
    parser.add_argument(
        "--models-dir",
        default=str(_ROOT / "ml" / "models"),
        help="Directory to save trained models",
    )
    parser.add_argument(
        "--results",
        default=str(_ROOT / "experiments" / "results" / "ml_results.json"),
        help="Path to save experiment results JSON",
    )
    args = parser.parse_args()

    # Build dataset if it doesn't exist
    if not os.path.exists(args.dataset):
        logger.info("Dataset not found; building from contracts/ ...")
        from ml.dataset_builder import build_dataset
        build_dataset(
            contracts_dir=str(_ROOT / "contracts"),
            output_path=args.dataset,
        )

    results = train_models(args.dataset, args.models_dir)

    # Pretty-print summary table
    print("\n" + "=" * 70)
    print(f"{'MODEL':<25} {'ACC':>7} {'PREC':>7} {'REC':>7} {'F1':>7} {'AUC':>7}")
    print("=" * 70)
    for mname, r in results.items():
        print(
            f"{mname:<25} {r['accuracy']:>7.3f} {r['precision']:>7.3f} "
            f"{r['recall']:>7.3f} {r['f1_score']:>7.3f} "
            f"{r['auc_roc'] if r['auc_roc'] is not None else 'N/A':>7}"
        )
    print("=" * 70)

    save_results(results, args.results)
    print(f"\nResults saved to: {args.results}")
