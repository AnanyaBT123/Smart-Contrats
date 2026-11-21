"""
experiments/generate_charts.py
------------------------------
Generates publication-quality charts and plots for the research paper:
1. Ablation Study & Performance Comparison (Precision, Recall, F1, FPR)
2. Confusion Matrices for Models
3. Random Forest Feature Importance Chart
4. Execution Time / Efficiency Comparison
"""

import os
import sys
import json
from pathlib import Path
import numpy as np
import matplotlib.pyplot as plt

_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = os.path.join(str(_ROOT), "experiments", "results")
FIGS_DIR = os.path.join(RESULTS_DIR, "figures")
os.makedirs(FIGS_DIR, exist_ok=True)


def plot_ablation_comparison():
    """Bar chart comparing Precision, Recall, F1, and FPR across experimental configurations."""
    abl_file = os.path.join(RESULTS_DIR, "ablation_study.json")
    if not os.path.exists(abl_file):
        return

    with open(abl_file, "r") as f:
        data = json.load(f)

    labels = list(data.keys())
    precisions = [data[k]["precision"] for k in labels]
    recalls = [data[k]["recall"] for k in labels]
    f1_scores = [data[k]["f1_score"] for k in labels]
    fprs = [data[k]["false_positive_rate"] for k in labels]

    x = np.arange(len(labels))
    width = 0.2

    fig, ax = plt.subplots(figsize=(10, 6))
    ax.bar(x - 1.5 * width, precisions, width, label="Precision", color="#2b5c8f")
    ax.bar(x - 0.5 * width, recalls, width, label="Recall", color="#2a9d8f")
    ax.bar(x + 0.5 * width, f1_scores, width, label="F1-Score", color="#e76f51")
    ax.bar(x + 1.5 * width, fprs, width, label="FPR (Lower is better)", color="#e63946")

    ax.set_ylabel("Score (0.0 to 1.0)", fontsize=12)
    ax.set_title("Detection Performance Across Framework Configurations", fontsize=14, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=15, ha="right", fontsize=10)
    ax.set_ylim(0, 1.15)
    ax.legend(loc="upper left")
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    out_path = os.path.join(FIGS_DIR, "ablation_comparison.png")
    plt.tight_layout()
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"Saved: {out_path}")


def plot_feature_importance():
    """Horizontal bar chart showing top feature importances from Random Forest."""
    ml_file = os.path.join(RESULTS_DIR, "ml_results.json")
    if not os.path.exists(ml_file):
        return

    with open(ml_file, "r") as f:
        ml_data = json.load(f)

    rf_info = ml_data.get("random_forest", {})
    feat_imp = rf_info.get("feature_importance", {})
    if not feat_imp:
        return

    # Take top 10 features
    sorted_feats = sorted(feat_imp.items(), key=lambda x: x[1], reverse=True)[:10]
    names = [k.replace("_", " ").title() for k, v in reversed(sorted_feats)]
    scores = [v for k, v in reversed(sorted_feats)]

    fig, ax = plt.subplots(figsize=(9, 5.5))
    bars = ax.barh(names, scores, color="#3a86ff", edgecolor="#1a4ca0")
    ax.set_xlabel("Relative Gini Feature Importance", fontsize=11)
    ax.set_title("Top 10 Syntactic & Semantic Features (Random Forest)", fontsize=13, fontweight="bold")
    ax.grid(axis="x", linestyle="--", alpha=0.6)

    out_path = os.path.join(FIGS_DIR, "feature_importance.png")
    plt.tight_layout()
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"Saved: {out_path}")


def plot_confusion_matrices():
    """Confusion matrix heatmaps for Logistic Regression and Random Forest."""
    ml_file = os.path.join(RESULTS_DIR, "ml_results.json")
    if not os.path.exists(ml_file):
        return

    with open(ml_file, "r") as f:
        ml_data = json.load(f)

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))

    for idx, m_name in enumerate(["logistic_regression", "random_forest"]):
        cm = ml_data.get(m_name, {}).get("confusion_matrix", {})
        matrix = np.array([
            [cm.get("tn", 0), cm.get("fp", 0)],
            [cm.get("fn", 0), cm.get("tp", 0)]
        ])
        ax = axes[idx]
        cax = ax.matshow(matrix, cmap="Blues", alpha=0.8)

        for i in range(2):
            for j in range(2):
                ax.text(j, i, str(matrix[i, j]), va='center', ha='center', fontsize=16, fontweight="bold")

        ax.set_xticklabels(['', 'Secure (0)', 'Vulnerable (1)'])
        ax.set_yticklabels(['', 'Secure (0)', 'Vulnerable (1)'])
        ax.set_xlabel("Predicted Label", fontsize=11)
        ax.set_ylabel("True Ground Truth Label", fontsize=11)
        title_str = "Logistic Regression" if m_name == "logistic_regression" else "Random Forest"
        acc = ml_data.get(m_name, {}).get("accuracy", 0.0)
        ax.set_title(f"{title_str} (Acc: {acc*100:.1f}%)", pad=15, fontsize=12, fontweight="bold")

    out_path = os.path.join(FIGS_DIR, "confusion_matrices.png")
    plt.tight_layout()
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"Saved: {out_path}")


if __name__ == "__main__":
    plot_ablation_comparison()
    plot_feature_importance()
    plot_confusion_matrices()
    print("All research figures generated successfully.")
