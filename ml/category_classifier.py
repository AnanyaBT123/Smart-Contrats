"""Dataset-trained, multi-label vulnerability category tagging."""

from __future__ import annotations

import pickle
import re
from pathlib import Path
from typing import Any

MODEL_PATH = Path(__file__).resolve().parent / "models" / "category_model.pkl"


def strip_solidity_comments(source_code: str) -> str:
    """Remove Solidity comments while retaining quoted string contents."""
    return re.sub(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/',
        lambda match: " " if match.group().startswith(("//", "/*")) else match.group(),
        source_code,
    )


def predict_categories(source_code: str, *, model_path: Path = MODEL_PATH,
                       threshold: float | None = None, limit: int = 5) -> list[dict[str, Any]]:
    """Return dataset-native category candidates for a Solidity source string."""
    if not model_path.is_file():
        return []
    with model_path.open("rb") as stream:
        bundle = pickle.load(stream)
    vectorizer = bundle["vectorizer"]
    classifier = bundle["classifier"]
    labels = bundle["labels"]
    cutoff = float(threshold if threshold is not None else bundle.get("threshold", 0.2))
    matrix = vectorizer.transform([strip_solidity_comments(source_code)])
    probabilities = classifier.predict_proba(matrix)[0]
    ranked = sorted(zip(labels, probabilities), key=lambda item: float(item[1]), reverse=True)
    return [
        {"category": label, "score": round(float(prob), 4), "source": "dataset-trained-ml"}
        for label, prob in ranked if float(prob) >= cutoff
    ][:limit]
