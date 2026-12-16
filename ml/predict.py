"""
ml/predict.py
-------------
Prediction entry point for smart contract vulnerability assessment.
Extracts features from the given contract and invokes the trained ML model.
"""

import os
from pathlib import Path
from typing import Dict, Any

from feature_extraction.extractor import extract_features
from ml.category_classifier import predict_categories
from ml.predictor import MLPredictor
from static_analysis.pattern_rules import tag_categories

_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = os.path.join(str(_ROOT), "ml", "models")


def predict(sol_file_path: str, model_name: str = "random_forest") -> Dict[str, Any]:
    """
    Predict vulnerability status and confidence for a Solidity contract file.
    """
    if not os.path.isfile(sol_file_path):
        raise FileNotFoundError(f"Contract file not found: {sol_file_path}")

    features = extract_features(sol_file_path)

    # Check if saved model exists
    model_file = os.path.join(MODELS_DIR, f"{model_name}.pkl")
    if os.path.exists(model_file):
        try:
            predictor = MLPredictor.load(MODELS_DIR)
            predictor.model_type = model_name
        except Exception:
            predictor = MLPredictor(model_type=model_name)
    else:
        predictor = MLPredictor(model_type=model_name)

    prob_vuln = predictor.predict_proba(features)
    prob_secure = 1.0 - prob_vuln
    pred_label = 1 if prob_vuln > 0.5 else 0

    if prob_vuln >= 0.75 or prob_vuln <= 0.25:
        confidence = "high"
    elif prob_vuln >= 0.60 or prob_vuln <= 0.40:
        confidence = "medium"
    else:
        confidence = "low"

    source = Path(sol_file_path).read_text(encoding="utf-8", errors="replace")

    # Rule layer: construct-level findings with evidence. A high-confidence
    # finding is a positive verdict on its own, because the statistical model
    # carries a corpus prior that cannot see a single missing guard.
    pattern_findings = tag_categories(source)
    confirmed_findings = [item for item in pattern_findings if item["confidence"] >= 0.6]
    pattern_label = 1 if confirmed_findings else 0

    category_predictions = predict_categories(source) if (pred_label == 1 or pattern_label == 1) else []
    rule_categories = {item["category"] for item in confirmed_findings}
    merged_categories = [
        {"category": item["category"], "score": item["confidence"],
         "source": "pattern-rule", "evidence": item["evidence"]}
        for item in confirmed_findings
    ] + [item for item in category_predictions if item["category"] not in rule_categories]

    verdict = "vulnerable" if (pred_label == 1 or pattern_label == 1) else "secure"

    return {
        "contract": os.path.basename(sol_file_path),
        "model": model_name,
        "predicted_label": pred_label,
        "predicted_class": "vulnerable" if pred_label == 1 else "secure",
        "probability_vulnerable": round(prob_vuln, 4),
        "probability_secure": round(prob_secure, 4),
        "confidence": confidence,
        "pattern_label": pattern_label,
        "pattern_findings": pattern_findings,
        "verdict": verdict,
        "verdict_source": "pattern_rules+ml" if pattern_label and pred_label else (
            "pattern_rules" if pattern_label else "ml"),
        "predicted_vulnerability_categories": merged_categories,
        "category_model": "category_model.pkl" if category_predictions else None,
        "features_used": features,
    }
