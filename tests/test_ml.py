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
MODELS_DIR = os.path.join(BASE_DIR, "ml", "models")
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
    def test_model_trained(self, trained_predictor):
        """
        After training, model files must exist in the models directory.
        Expect at least logistic_regression.pkl and random_forest.pkl.
        """
        trained_predictor.save(MODELS_DIR)
        expected_files = [
            "logistic_regression.pkl",
            "random_forest.pkl",
        ]
        for fname in expected_files:
            fpath = os.path.join(MODELS_DIR, fname)
            assert os.path.exists(fpath), f"Model file not found: {fpath}"

    def test_model_loadable(self, trained_predictor):
        """Saved model files must be loadable with pickle / joblib."""
        trained_predictor.save(MODELS_DIR)
        lr_path = os.path.join(MODELS_DIR, "logistic_regression.pkl")
        with open(lr_path, "rb") as f:
            model = pickle.load(f)
        assert model is not None, "Loaded logistic regression model is None"
        # Must have sklearn-style predict method
        assert hasattr(model, "predict"), "Loaded model missing predict() method"

    def test_model_reload_gives_same_predictions(self, trained_predictor):
        """
        Loading a saved model and running predictions should produce the
        same result as the in-memory model.
        """
        trained_predictor.save(MODELS_DIR)
        reloaded = MLPredictor.load(MODELS_DIR)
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
