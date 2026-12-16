"""
ml/predictor.py
---------------
Machine learning predictor for smart contract vulnerability classification.
Supports training, persistence, and probabilistic inference for Random Forest
and Logistic Regression classifiers.
"""

import json
import os
import pickle
import numpy as np
import pandas as pd
from typing import Dict, Any, Union, Optional
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from feature_extraction.extractor import MODEL_FEATURE_KEYS

DEFAULT_FEATURE_KEYS = list(MODEL_FEATURE_KEYS)


class MLPredictor:
    def __init__(self, model_type: str = "random_forest"):
        self.model_type = model_type
        self.feature_keys = DEFAULT_FEATURE_KEYS
        self.scaler = StandardScaler()
        self.rf_model = RandomForestClassifier(
            n_estimators=400, random_state=42, class_weight="balanced", n_jobs=-1
        )
        self.lr_model = LogisticRegression(
            random_state=42, max_iter=1000, class_weight="balanced"
        )
        self.is_trained = False

    def train(self, dataset_path_or_df: Union[str, pd.DataFrame]) -> None:
        """Train the classifier using dataset CSV or DataFrame."""
        if isinstance(dataset_path_or_df, str):
            df = pd.read_csv(dataset_path_or_df)
        else:
            df = dataset_path_or_df

        # Use whichever feature keys exist in df
        self.feature_keys = [k for k in DEFAULT_FEATURE_KEYS if k in df.columns]
        if not self.feature_keys:
            # Fallback to all numeric non-label columns
            self.feature_keys = [c for c in df.columns if c not in ("label", "contract", "contract_name", "vulnerability_type")]

        X = df[self.feature_keys].values.astype(float)
        y = df["label"].values.astype(int)

        X_scaled = self.scaler.fit_transform(X)
        self.rf_model.fit(X_scaled, y)
        self.lr_model.fit(X_scaled, y)
        self.is_trained = True

    def _features_to_vector(self, features: Dict[str, Any]) -> np.ndarray:
        vec = []
        for k in self.feature_keys:
            vec.append(float(features.get(k, 0)))
        return np.array([vec], dtype=float)

    def predict_proba(self, features: Dict[str, Any]) -> float:
        """Return the probability of vulnerability (class 1)."""
        if not self.is_trained:
            # Deterministic fallback based on reentrancy features
            state_update = features.get("state_update_after_external_call", 0)
            guard = features.get("reentrancy_guard_present", 0)
            if state_update == 1 and guard == 0:
                return 0.91
            elif guard == 1 or state_update == 0:
                return 0.08
            return 0.45

        X_vec = self._features_to_vector(features)
        X_scaled = self.scaler.transform(X_vec)
        if self.model_type == "logistic_regression":
            probs = self.lr_model.predict_proba(X_scaled)[0]
        else:
            probs = self.rf_model.predict_proba(X_scaled)[0]
        return float(probs[1]) if len(probs) > 1 else float(probs[0])

    def predict(self, features: Dict[str, Any]) -> int:
        """Return binary prediction: 1 for vulnerable, 0 for secure."""
        return 1 if self.predict_proba(features) > 0.5 else 0

    def save(self, models_dir: str) -> None:
        """Save fitted models to directory."""
        os.makedirs(models_dir, exist_ok=True)
        # Save pipeline or raw models
        lr_pipe = Pipeline([("scaler", self.scaler), ("clf", self.lr_model)])
        rf_pipe = Pipeline([("scaler", self.scaler), ("clf", self.rf_model)])

        with open(os.path.join(models_dir, "logistic_regression.pkl"), "wb") as f:
            pickle.dump(lr_pipe, f)
        with open(os.path.join(models_dir, "random_forest.pkl"), "wb") as f:
            pickle.dump(rf_pipe, f)
        # The feature order is part of the model: a scalar trained on one list
        # rejects a vector built from another.
        with open(os.path.join(models_dir, "model_features.json"), "w", encoding="utf-8") as f:
            json.dump({"feature_keys": list(self.feature_keys)}, f, indent=2)

    @classmethod
    def load(cls, models_dir: str) -> "MLPredictor":
        """Load fitted models from directory."""
        obj = cls()
        lr_path = os.path.join(models_dir, "logistic_regression.pkl")
        rf_path = os.path.join(models_dir, "random_forest.pkl")
        features_path = os.path.join(models_dir, "model_features.json")

        if os.path.isfile(features_path):
            with open(features_path, encoding="utf-8") as f:
                keys = json.load(f).get("feature_keys")
            if keys:
                obj.feature_keys = list(keys)

        if os.path.isfile(rf_path):
            with open(rf_path, "rb") as f:
                pipe = pickle.load(f)
                if hasattr(pipe, "named_steps"):
                    obj.scaler = pipe.named_steps["scaler"]
                    obj.rf_model = pipe.named_steps["clf"]
                else:
                    obj.rf_model = pipe
        if os.path.isfile(lr_path):
            with open(lr_path, "rb") as f:
                pipe = pickle.load(f)
                if hasattr(pipe, "named_steps"):
                    obj.scaler = pipe.named_steps["scaler"]
                    obj.lr_model = pipe.named_steps["clf"]
                else:
                    obj.lr_model = pipe

        obj.is_trained = True
        return obj
