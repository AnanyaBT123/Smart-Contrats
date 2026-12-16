"""
Tests for the ML prediction module.
Covers: model training, prediction probabilities, model persistence, and dataset integrity.
"""
import pytest
import sys
import os
import pickle

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.predictor import MLPredictor
from ml.train import train_models, load_dataset

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET_PATH = os.path.join(BASE_DIR, "datasets", "contract_features.csv")

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def trained_predictor():
    """Return a trained MLPredictor instance (trained once per test session)."""
    predictor = MLPredictor()
    predictor.train(DATASET_PATH)
    return predictor


@pytest.fixture(scope="module")
def dataset():
    """Load the feature dataset once per test session."""
    return load_dataset(DATASET_PATH)


# Canonical feature vectors for deterministic contract types
VULNERABLE_FEATURES = {
    "state_update_after_external_call": 1,
    "reentrancy_guard_present": 0,
    "external_call_present": 1,
    "uses_transfer_or_send": 0,
    "has_withdraw_function": 1,
    "has_modifier": 0,
    "function_count": 3,
    "loc": 45,
}

SECURE_FEATURES = {
    "state_update_after_external_call": 0,
    "reentrancy_guard_present": 1,
    "external_call_present": 1,
    "uses_transfer_or_send": 1,
    "has_withdraw_function": 1,
    "has_modifier": 1,
    "function_count": 3,
    "loc": 50,
}


# ---------------------------------------------------------------------------
# Prediction tests
# ---------------------------------------------------------------------------

class TestMLPredictions:
    def test_predict_vulnerable(self, trained_predictor):
        """VulnerableVault feature vector should yield probability > 0.5."""
        prob = trained_predictor.predict_proba(VULNERABLE_FEATURES)
        assert prob > 0.5, (
            f"Expected probability > 0.5 for vulnerable contract, got {prob:.3f}"
        )

    def test_predict_secure(self, trained_predictor):
        """SecureVault feature vector should yield probability <= 0.5."""
        prob = trained_predictor.predict_proba(SECURE_FEATURES)
        assert prob <= 0.5, (
            f"Expected probability <= 0.5 for secure contract, got {prob:.3f}"
        )

    def test_predict_binary_vulnerable(self, trained_predictor):
        """Binary predict() should return 1 for the vulnerable feature vector."""
        label = trained_predictor.predict(VULNERABLE_FEATURES)
        assert label == 1, f"Expected label=1 for vulnerable, got {label}"

    def test_predict_binary_secure(self, trained_predictor):
        """Binary predict() should return 0 for the secure feature vector."""
        label = trained_predictor.predict(SECURE_FEATURES)
        assert label == 0, f"Expected label=0 for secure, got {label}"

    def test_probability_in_range(self, trained_predictor):
        """predict_proba must always return a value in [0, 1]."""
        for features in (VULNERABLE_FEATURES, SECURE_FEATURES):
            prob = trained_predictor.predict_proba(features)
            assert 0.0 <= prob <= 1.0, f"Probability out of range: {prob}"


# ---------------------------------------------------------------------------
# Model persistence tests
# ---------------------------------------------------------------------------

class TestModelPersistence:
    def test_model_trained(self, trained_predictor, tmp_path):
        """
        After training, model files must exist in the models directory.
        Expect at least logistic_regression.pkl and random_forest.pkl.
        """
        trained_predictor.save(str(tmp_path))
        expected_files = [
            "logistic_regression.pkl",
            "random_forest.pkl",
        ]
        for fname in expected_files:
            fpath = os.path.join(tmp_path, fname)
            assert os.path.exists(fpath), f"Model file not found: {fpath}"

    def test_model_loadable(self, trained_predictor, tmp_path):
        """Saved model files must be loadable with pickle / joblib."""
        trained_predictor.save(str(tmp_path))
        lr_path = os.path.join(tmp_path, "logistic_regression.pkl")
        with open(lr_path, "rb") as f:
            model = pickle.load(f)
        assert model is not None, "Loaded logistic regression model is None"
        # Must have sklearn-style predict method
        assert hasattr(model, "predict"), "Loaded model missing predict() method"

    def test_model_reload_gives_same_predictions(self, trained_predictor, tmp_path):
        """
        Loading a saved model and running predictions should produce the
        same result as the in-memory model.
        """
        trained_predictor.save(str(tmp_path))
        reloaded = MLPredictor.load(str(tmp_path))
        for features in (VULNERABLE_FEATURES, SECURE_FEATURES):
            original_prob = trained_predictor.predict_proba(features)
            reloaded_prob = reloaded.predict_proba(features)
            assert abs(original_prob - reloaded_prob) < 1e-6, (
                f"Reloaded model gave different prediction: {original_prob} vs {reloaded_prob}"
            )


# ---------------------------------------------------------------------------
# Dataset integrity tests
# ---------------------------------------------------------------------------

class TestDatasetIntegrity:
    REQUIRED_COLUMNS = [
        "state_update_after_external_call",
        "reentrancy_guard_present",
        "external_call_present",
        "uses_transfer_or_send",
        "has_withdraw_function",
        "has_modifier",
        "function_count",
        "loc",
        "label",
    ]

    def test_dataset_loads(self, dataset):
        """Dataset must load as a non-empty DataFrame."""
        assert isinstance(dataset, pd.DataFrame), "Dataset is not a pandas DataFrame"
        assert len(dataset) > 0, "Dataset is empty"

    def test_dataset_shape(self, dataset):
        """Dataset must contain all required columns."""
        for col in self.REQUIRED_COLUMNS:
            assert col in dataset.columns, f"Missing column '{col}' in dataset"

    def test_no_nan_values(self, dataset):
        """Dataset must not contain any NaN values."""
        nan_counts = dataset[self.REQUIRED_COLUMNS].isnull().sum()
        cols_with_nan = nan_counts[nan_counts > 0]
        assert cols_with_nan.empty, (
            f"Dataset contains NaN values in columns: {cols_with_nan.to_dict()}"
        )

    def test_label_binary(self, dataset):
        """Label column must contain only 0 and 1."""
        unique_labels = set(dataset["label"].unique())
        assert unique_labels.issubset({0, 1}), (
            f"Non-binary labels found: {unique_labels}"
        )

    def test_dataset_has_both_classes(self, dataset):
        """Dataset must contain both positive and negative examples."""
        label_counts = dataset["label"].value_counts()
        assert 0 in label_counts.index, "Dataset has no negative examples (label=0)"
        assert 1 in label_counts.index, "Dataset has no positive examples (label=1)"

    def test_feature_values_non_negative(self, dataset):
        """Binary/count features must be non-negative."""
        binary_cols = [
            "state_update_after_external_call", "reentrancy_guard_present",
            "external_call_present", "uses_transfer_or_send",
            "has_withdraw_function", "has_modifier",
        ]
        for col in binary_cols:
            assert (dataset[col] >= 0).all(), f"Negative values found in '{col}'"

    def test_train_test_split_possible(self, dataset):
        """Dataset must be large enough to split into train and test sets."""
        min_samples = 10  # reasonable minimum for any ML experiment
        assert len(dataset) >= min_samples, (
            f"Dataset too small to split: {len(dataset)} rows"
        )


# ---------------------------------------------------------------------------
# Shipped model artifacts and the audit pipeline
# ---------------------------------------------------------------------------

class TestShippedModels:
    """The committed pickles must load and predict in this environment."""

    def test_shipped_models_load_and_predict(self):
        models_dir = os.path.join(BASE_DIR, "ml", "models")
        predictor = MLPredictor.load(models_dir)
        vulnerable_prob = predictor.predict_proba(VULNERABLE_FEATURES)
        secure_prob = predictor.predict_proba(SECURE_FEATURES)
        for name, value in (("vulnerable", vulnerable_prob), ("secure", secure_prob)):
            assert isinstance(value, (float, np.floating)), (
                f"{name} prediction is not a probability: {value!r}"
            )
            assert 0.0 <= value <= 1.0


class TestAuditConsolidated:
    """The audit's central claim is a split that never straddles a split group."""

    @staticmethod
    def _rows(groups=20, per_group=3):
        rows = []
        for group in range(groups):
            for index in range(per_group):
                rows.append({
                    "model_eligible": True,
                    "content_sha256": f"sha-{group}-{index}",
                    "split_group": f"group-{group}",
                    "split": "train",
                    "label": (group + index) % 2,
                    "source_datasets": ["paper1"],
                    "features": {},
                })
        return rows

    def test_repaired_split_keeps_groups_on_one_side(self, tmp_path):
        from ml import audit_consolidated as audit

        rows = self._rows()
        frame = audit.eligible_frame(rows)
        result = audit.rebuild(tmp_path, rows, frame)

        train = pd.read_csv(tmp_path / "train_features.csv")
        test = pd.read_csv(tmp_path / "test_features.csv")
        assert result["split_group_overlap"] == 0
        assert not set(train["split_group"]) & set(test["split_group"]), (
            "a split_group appears on both sides of the repaired split"
        )
        assert len(train) + len(test) == len(frame), "rebuild dropped eligible rows"
        assert (tmp_path / "rebuild.json").is_file()

    def test_bucket_is_deterministic_and_valid(self):
        from ml import audit_consolidated as audit

        groups = [f"group-{i}" for i in range(200)]
        first = [audit._bucket(g) for g in groups]
        assert first == [audit._bucket(g) for g in groups], "bucket is not deterministic"
        assert set(first) <= {"train", "test"}
        assert first.count("test") > 0 and first.count("train") > 0, (
            "hash split produced a single side"
        )

    def test_metrics_handles_single_class(self):
        from ml import audit_consolidated as audit

        result = audit.metrics([1, 1, 1, 1], [1, 0, 1, 1], [0.9, 0.4, 0.8, 0.7])
        assert result["roc_auc"] is None, "AUC is undefined with one class present"
        assert result["confusion_matrix"] == {"tn": 0, "fp": 0, "fn": 1, "tp": 3}
        assert result["n"] == 4

    def _run_main(self, monkeypatch, out, *extra):
        import sys
        from ml import audit_consolidated as audit

        calls = []

        def fake_candidate(out_dir, frame, integrity_result):
            calls.append("candidate")
            return audit._write_stage(out_dir, "candidate", {"generated": "fresh", "from": "call"})

        monkeypatch.setattr(audit, "candidate", fake_candidate)
        monkeypatch.setattr(audit, "load_rows", lambda: [])
        monkeypatch.setattr(audit, "eligible_frame", lambda rows: pd.DataFrame(
            {"split_group": [], "split": [], "canonical_split": []}))
        monkeypatch.setattr(sys, "argv",
                            ["audit_consolidated", "--out", str(out), "--stages", "candidate", *extra])
        return audit.main(), calls

    def test_resume_skips_completed_candidate_stage(self, tmp_path, monkeypatch):
        import json
        from ml import audit_consolidated as audit

        _, fresh_calls = self._run_main(monkeypatch, tmp_path / "fresh")
        assert fresh_calls == ["candidate"], "candidate stage did not run without --resume"

        stored = tmp_path / "stored"
        stored.mkdir()
        (stored / "candidate.json").write_text(
            json.dumps({"generated": "already done", "from": "disk"}), encoding="utf-8")
        result, resumed_calls = self._run_main(monkeypatch, stored, "--resume")

        assert resumed_calls == [], "--resume re-ran the candidate stage that was already done"
        assert result["candidate"]["from"] == "disk", "resume did not reuse the stored stage result"
        assert audit._stage_done(stored, "candidate")["from"] == "disk", (
            "resume overwrote the checkpointed candidate stage"
        )


def test_feature_extraction_ignores_comments_and_strings():
    """Prose in comments or string literals must not set code features."""
    from feature_extraction.extractor import extract_features_from_source

    source = """
    pragma solidity ^0.8.19;
    contract CommentOnly {
        // A reentrancy is now harmless and selfdestruct is never called here.
        /* delegatecall and tx.origin are only mentioned in this comment */
        string public note = "block.timestamp and .call appear only as text";
        function ping() external pure returns (uint256) { return 1; }
    }
    """
    features = extract_features_from_source(source)

    assert features["timestamp_dependency"] == 0, "comment text set timestamp_dependency"
    assert features["selfdestruct_present"] == 0, "comment text set selfdestruct_present"
    assert features["delegatecall_present"] == 0, "comment text set delegatecall_present"
    assert features["tx_origin_usage"] == 0, "comment text set tx_origin_usage"
    assert features["external_call_present"] == 0, "string literal set external_call_present"


def test_consolidated_split_is_group_disjoint():
    """Every split_group must land wholly in train or wholly in test."""
    import hashlib

    train = pd.read_csv(os.path.join(BASE_DIR, "datasets", "consolidated", "train_features.csv"))
    test = pd.read_csv(os.path.join(BASE_DIR, "datasets", "consolidated", "test_features.csv"))

    shared = set(train["split_group"]) & set(test["split_group"])
    assert not shared, f"{len(shared)} split groups appear in both splits"

    for frame, expected in ((train, "train"), (test, "test")):
        for group in frame["split_group"].unique():
            bucket = int(hashlib.sha256(group.encode()).hexdigest()[:8], 16) % 10
            assert (bucket < 2) == (expected == "test"), f"split for {group} ignores the hash rule"


def test_semantic_feature_extraction_covers_construct_patterns():
    """Construct-level patterns must be extracted from code, not inferred."""
    from feature_extraction.extractor import extract_features_from_source

    source = """
    pragma solidity 0.8.19;
    contract Patterns {
        address public owner = msg.sender;
        mapping(address => uint256) public balances;
        function pick() external view returns (uint256) {
            return uint256(block.timestamp) % 2;
        }
        function setOwner(address next) external { owner = next; }
        function math(uint256 a) external pure returns (uint256) {
            unchecked { return a * 2; }
        }
    }
    """
    features = extract_features_from_source(source)

    assert features["unchecked_block_present"] == 1
    assert features["block_randomness"] == 1
    assert features["unprotected_state_write"] == 1
    assert features["safe_math_used"] == 0


def test_semantic_features_do_not_fire_on_a_guarded_contract():
    """A guarded counterpart must not pick up the same construct flags."""
    from feature_extraction.extractor import extract_features_from_source

    source = """
    pragma solidity 0.8.19;
    contract Guarded {
        address public owner = msg.sender;
        modifier onlyOwner() { require(msg.sender == owner); _; }
        function setOwner(address next) external onlyOwner { owner = next; }
        function pay(address payable to) external onlyOwner {
            (bool ok,) = to.call{value: address(this).balance}("");
            require(ok, "transfer failed");
        }
    }
    """
    features = extract_features_from_source(source)

    assert features["unprotected_state_write"] == 0
    assert features["unchecked_block_present"] == 0


def test_category_model_metadata_carries_heldout_evaluation():
    """The shipped tagger must store held-out multi-label metrics, not train-only claims."""
    import json
    from pathlib import Path
    meta = json.loads(Path("ml/models/category_model_metadata.json").read_text())
    evaluation = meta.get("evaluation")
    assert evaluation, "category model metadata must contain a held-out evaluation"
    assert evaluation["test_rows"] > 0
    assert 0.0 < evaluation["threshold"] < 1.0
    assert evaluation["micro_f1"] >= 0.5, evaluation
    assert evaluation["micro_precision"] >= 0.5 and evaluation["micro_recall"] >= 0.5
    per_label = evaluation["per_label"]
    assert per_label, "per-label metrics must be recorded"
    strong = {k: v["f1"] for k, v in per_label.items() if v["support"] >= 20}
    assert strong and max(strong.values()) >= 0.6, strong


def test_shipped_category_model_loads_and_predicts():
    """The pickle on disk must load under the pinned sklearn and return tags."""
    import pickle
    from pathlib import Path
    bundle = pickle.loads(Path("ml/models/category_model.pkl").read_bytes())
    assert bundle["classifier"] is not None and bundle["vectorizer"] is not None
    assert bundle["labels"] and 0 < bundle["threshold"] < 1
    X = bundle["vectorizer"].transform(["function f(){ msg.sender.call(abi.encode(data)); }"])
    proba = bundle["classifier"].predict_proba(X)
    assert proba.shape[1] == len(bundle["labels"])
    assert (proba >= 0).all() and (proba <= 1).all()
