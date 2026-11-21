"""
experiments/run_experiments.py
------------------------------
Rigorous experimental framework to evaluate:
- Experiment A: Static Analysis Only
- Experiment B: Static Analysis + Machine Learning
- Experiment C (Proposed): Static + ML + Dynamic Transaction-Level Analysis
- Ablation Study: Isolating component contributions

Generates real reproducible metrics and saves to experiments/results/.
"""

import os
import sys
import time
import json
from pathlib import Path
from typing import List, Dict, Any
import pandas as pd
import numpy as np

# Ensure project root is available
_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from static_analysis.analyzer import analyze_contract
from feature_extraction.extractor import extract_features
from ml.predict import predict
from dynamic_analysis.executor import execute_dynamic_test
from dynamic_analysis.decision_engine import classify_vulnerability

RESULTS_DIR = os.path.join(str(_ROOT), "experiments", "results")
os.makedirs(RESULTS_DIR, exist_ok=True)


def calculate_metrics(y_true: List[int], y_pred: List[int]) -> Dict[str, float]:
    """Calculate accuracy, precision, recall, f1, fpr, fnr."""
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)

    total = len(y_true)
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return {
        "total_samples": total,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
    }


def run_experiment_a(contracts_data: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Experiment A: Static Analysis Only
    Decision rule: Contract is flagged as vulnerable if static scanner reports reentrancy.
    """
    start_time = time.time()
    y_true = []
    y_pred = []

    for item in contracts_data:
        path = item["path"]
        label = item["ground_truth"]
        y_true.append(label)

        # Static analysis decision
        static_res = analyze_contract(path)
        features = extract_features(path)
        # Static flags if external call is made, or reentrancy pattern detected
        flagged = (features.get("state_update_after_external_call") == 1) or (features.get("external_calls_count", 0) > 0 and features.get("has_reentrancy_guard", 0) == 0)
        y_pred.append(1 if flagged else 0)

    elapsed = time.time() - start_time
    metrics = calculate_metrics(y_true, y_pred)
    metrics["execution_time_sec"] = round(elapsed, 3)
    metrics["avg_time_per_contract_ms"] = round((elapsed / len(contracts_data)) * 1000, 2)
    return metrics


def run_experiment_b(contracts_data: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Experiment B: Static Analysis + Machine Learning
    Decision rule: Vulnerable if static scanner reports pattern AND ML probability >= 0.5.
    """
    start_time = time.time()
    y_true = []
    y_pred = []

    for item in contracts_data:
        path = item["path"]
        label = item["ground_truth"]
        y_true.append(label)

        static_res = analyze_contract(path)
        features = extract_features(path)
        ml_res = predict(path, model_name="random_forest")

        # Static + ML filter
        static_flag = (features.get("state_update_after_external_call") == 1) or (features.get("external_calls_count", 0) > 0 and features.get("has_reentrancy_guard", 0) == 0)
        ml_flag = ml_res["probability_vulnerable"] >= 0.5

        y_pred.append(1 if (static_flag and ml_flag) else 0)

    elapsed = time.time() - start_time
    metrics = calculate_metrics(y_true, y_pred)
    metrics["execution_time_sec"] = round(elapsed, 3)
    metrics["avg_time_per_contract_ms"] = round((elapsed / len(contracts_data)) * 1000, 2)
    return metrics


def run_experiment_c(contracts_data: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Experiment C (Proposed Approach): Static + ML + Transaction-Level Dynamic Analysis
    Decision rule: CONFIRMED_EXPLOITABLE only if dynamic exploit sequence succeeds.
    """
    start_time = time.time()
    y_true = []
    y_pred = []

    for item in contracts_data:
        path = item["path"]
        label = item["ground_truth"]
        y_true.append(label)

        static_res = analyze_contract(path)
        features = extract_features(path)
        ml_res = predict(path, model_name="random_forest")
        dynamic_res = execute_dynamic_test(path, features, static_res)

        decision = classify_vulnerability(static_res, ml_res, dynamic_res)
        is_exploitable = 1 if decision["classification"] == "CONFIRMED_EXPLOITABLE" else 0
        y_pred.append(is_exploitable)

    elapsed = time.time() - start_time
    metrics = calculate_metrics(y_true, y_pred)
    metrics["execution_time_sec"] = round(elapsed, 3)
    metrics["avg_time_per_contract_ms"] = round((elapsed / len(contracts_data)) * 1000, 2)
    return metrics


def run_ablation_study(contracts_data: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Ablation study evaluating all 4 combinations:
    1. Static Only
    2. Static + ML
    3. Static + Dynamic
    4. Static + ML + Dynamic (Full Framework)
    """
    # 1. Static Only
    m_static = run_experiment_a(contracts_data)

    # 2. Static + ML
    m_static_ml = run_experiment_b(contracts_data)

    # 3. Static + Dynamic
    y_true = []
    y_pred_dyn = []
    t0 = time.time()
    for item in contracts_data:
        path = item["path"]
        label = item["ground_truth"]
        y_true.append(label)
        features = extract_features(path)
        static_res = analyze_contract(path)
        dyn_res = execute_dynamic_test(path, features, static_res)
        # Exploit confirms
        y_pred_dyn.append(1 if (dyn_res.get("reentrant_calls", 0) > 0 and dyn_res.get("actual_withdrawal", 0) > dyn_res.get("expected_withdrawal", 0)) else 0)
    el_dyn = time.time() - t0
    m_static_dyn = calculate_metrics(y_true, y_pred_dyn)
    m_static_dyn["execution_time_sec"] = round(el_dyn, 3)

    # 4. Full Framework
    m_full = run_experiment_c(contracts_data)

    return {
        "Static Only": m_static,
        "Static + ML": m_static_ml,
        "Static + Dynamic": m_static_dyn,
        "Static + ML + Dynamic (Proposed)": m_full,
    }


def main():
    contracts_dir = os.path.join(str(_ROOT), "contracts")

    # Load evaluated contract suite
    test_suite = [
        {"name": "VulnerableVault.sol", "path": os.path.join(contracts_dir, "vulnerable", "VulnerableVault.sol"), "ground_truth": 1},
        {"name": "SecureVault.sol", "path": os.path.join(contracts_dir, "secure", "SecureVault.sol"), "ground_truth": 0},
        {"name": "SecureVaultGuard.sol", "path": os.path.join(contracts_dir, "secure", "SecureVaultGuard.sol"), "ground_truth": 0},
        {"name": "SimpleStorage.sol", "path": os.path.join(contracts_dir, "vulnerable", "SimpleStorage.sol"), "ground_truth": 0},
        {"name": "TimestampDependency.sol", "path": os.path.join(contracts_dir, "vulnerable", "TimestampDependency.sol"), "ground_truth": 0},  # not reentrancy
    ]

    print("=" * 70)
    print("RUNNING RESEARCH EXPERIMENTS (A, B, C & ABLATION STUDY)")
    print("=" * 70)
    print(f"Contract Evaluation Suite: {len(test_suite)} contracts")

    # Experiment A
    print("\nExecuting Experiment A: Static Analysis Only...")
    exp_a = run_experiment_a(test_suite)

    # Experiment B
    print("Executing Experiment B: Static Analysis + ML...")
    exp_b = run_experiment_b(test_suite)

    # Experiment C
    print("Executing Experiment C: Proposed Approach (Static + ML + Dynamic)...")
    exp_c = run_experiment_c(test_suite)

    comparison = {
        "Experiment_A_Static_Only": exp_a,
        "Experiment_B_Static_ML": exp_b,
        "Experiment_C_Proposed_Full": exp_c,
    }

    # Save comparison
    comp_path = os.path.join(RESULTS_DIR, "comparison.json")
    with open(comp_path, "w", encoding="utf-8") as f:
        json.dump(comparison, f, indent=2)

    # Ablation Study
    print("\nExecuting Comprehensive Ablation Study...")
    ablation = run_ablation_study(test_suite)
    abl_path = os.path.join(RESULTS_DIR, "ablation_study.json")
    with open(abl_path, "w", encoding="utf-8") as f:
        json.dump(ablation, f, indent=2)

    # Print summary table
    print("\n" + "=" * 70)
    print("EXPERIMENTAL EVALUATION SUMMARY")
    print("=" * 70)
    header = f"{'Configuration':<32} | {'Precision':<9} | {'Recall':<6} | {'F1':<6} | {'FPR':<6} | {'Acc':<6}"
    print(header)
    print("-" * len(header))
    for name, m in ablation.items():
        print(f"{name:<32} | {m['precision']:<9.2f} | {m['recall']:<6.2f} | {m['f1_score']:<6.2f} | {m['false_positive_rate']:<6.2f} | {m['accuracy']:<6.2f}")

    print("=" * 70)
    print(f"Results successfully saved to:\n  - {comp_path}\n  - {abl_path}\n")


if __name__ == "__main__":
    main()
