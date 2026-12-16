"""Held-out evaluation: the shipped system on contracts it never trained on.

These tests pin two properties that matter for new, unseen contracts:
the evaluation set cannot leak into training, and the rule layer still detects
and names the vulnerability class on it.
"""

import json
import os

import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELDOUT_DIR = os.path.join(BASE_DIR, "datasets", "testing")
HELDOUT_CSV = os.path.join(HELDOUT_DIR, "heldout_contracts.csv")

DETECTION_THRESHOLD = 0.6


def _heldout() -> pd.DataFrame:
    assert os.path.isfile(HELDOUT_CSV), f"missing {HELDOUT_CSV}; run python -m ml.build_heldout_dataset"
    return pd.read_csv(HELDOUT_CSV)


def test_heldout_manifest_proves_no_training_leakage():
    manifest = json.load(open(os.path.join(HELDOUT_DIR, "manifest.json"), encoding="utf-8"))
    assert manifest["purpose"].startswith("held-out evaluation only")
    assert manifest["corpus_hash_overlap"] == 0, "held-out rows share content with the training corpus"
    assert manifest["duplicate_rows_within_heldout"] == 0
    assert manifest["rows"] == len(_heldout())


def test_heldout_covers_every_suite_category():
    manifest = json.load(open(os.path.join(HELDOUT_DIR, "manifest.json"), encoding="utf-8"))
    ground_truth = json.load(open(os.path.join(
        BASE_DIR, "tests", "solidity_vulnerability_suite", "manifests", "ground_truth.json"), encoding="utf-8"))
    expected = {case["vulnerability_category"] for case in ground_truth["cases"]}
    assert expected <= set(manifest["categories"])


def test_rule_layer_detects_and_names_categories_on_heldout():
    """Recall and specificity of the category tags on contracts never seen in training."""
    from static_analysis.pattern_rules import tag_categories

    frame = _heldout()
    true_positive = false_negative = true_negative = false_positive = 0
    misses = []
    for _, row in frame.iterrows():
        with open(os.path.join(BASE_DIR, row["source_path"]), encoding="utf-8", errors="replace") as stream:
            tags = {item["category"] for item in tag_categories(stream.read())
                    if item["confidence"] >= DETECTION_THRESHOLD}
        if row["label"] == 1:
            hit = row["vulnerability_category"] in tags
            true_positive += hit
            false_negative += not hit
            if not hit:
                misses.append(row["source_path"])
        else:
            true_negative += not tags
            false_positive += bool(tags)

    recall = true_positive / (true_positive + false_negative)
    specificity = true_negative / (true_negative + false_positive)
    assert recall >= 0.90, f"category recall {recall:.2f} on held-out; misses: {misses}"
    assert specificity >= 0.90, f"secure false-positive rate {1 - specificity:.2f} on held-out"


def test_predict_tags_a_new_contract_end_to_end():
    """A new contract file gets a verdict, a category tag and its evidence."""
    from ml.predict import predict

    result = predict(os.path.join(BASE_DIR, "contracts", "vulnerable", "VulnerableVault.sol"))
    assert result["verdict"] == "vulnerable"
    assert result["pattern_label"] == 1
    categories = {item["category"] for item in result["predicted_vulnerability_categories"]}
    assert "reentrancy" in categories
    assert all(item["source"] in {"pattern-rule", "dataset-trained-ml"}
               for item in result["predicted_vulnerability_categories"])
    assert result["pattern_findings"], "a positive verdict must carry rule evidence"
