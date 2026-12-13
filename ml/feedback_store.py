"""Persistent analyst feedback and confirmed-example training workflow.

Downloaded and prepared source datasets remain read-only. Reviewed examples are
stored separately in ``data/security_feedback.sqlite3`` and only confirmed,
previously unseen vulnerability categories are used for retraining.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import sqlite3
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "data" / "security_feedback.sqlite3"
BASE_DATASET = ROOT / "datasets" / "consolidated" / "train_features.csv"
MODELS_DIR = ROOT / "ml" / "models"
FEATURE_KEYS = (
    "state_update_after_external_call", "reentrancy_guard_present",
    "external_call_present", "uses_transfer_or_send",
    "has_withdraw_function", "has_modifier", "function_count", "loc",
)
VERDICTS = {"CONFIRMED_EXPLOITABLE", "REFUTED", "UNDETERMINED"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=20)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS analysis_cases (
            case_id TEXT PRIMARY KEY,
            source_hash TEXT NOT NULL,
            contract_name TEXT NOT NULL,
            source_code TEXT NOT NULL,
            category TEXT NOT NULL,
            signature_hash TEXT NOT NULL DEFAULT '',
            features_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            initial_verdict TEXT NOT NULL,
            final_verdict TEXT NOT NULL DEFAULT 'UNDETERMINED',
            novelty_status TEXT NOT NULL,
            review_note TEXT NOT NULL DEFAULT '',
            training_status TEXT NOT NULL DEFAULT 'awaiting_review',
            created_at TEXT NOT NULL,
            reviewed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS training_examples (
            example_id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL UNIQUE,
            source_hash TEXT NOT NULL UNIQUE,
            category TEXT NOT NULL,
            signature_hash TEXT NOT NULL,
            features_json TEXT NOT NULL,
            label INTEGER NOT NULL CHECK(label = 1),
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            FOREIGN KEY(case_id) REFERENCES analysis_cases(case_id)
        );
    """)
    # Upgrade databases created by an earlier version of the feedback module.
    for table in ("analysis_cases", "training_examples"):
        columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
        if "signature_hash" not in columns:
            db.execute(f"ALTER TABLE {table} ADD COLUMN signature_hash TEXT NOT NULL DEFAULT ''")
    return db


def _dataset_categories() -> set[str]:
    if not BASE_DATASET.exists():
        return set()
    try:
        with BASE_DATASET.open(newline="", encoding="utf-8-sig") as fh:
            return {category.strip().casefold()
                    for row in csv.DictReader(fh) for category in
                    str(row.get("vulnerability_type", "")).split(";") if category.strip()}
    except OSError:
        return set()


def represented_categories() -> list[str]:
    categories = _dataset_categories()
    with _connect() as db:
        categories.update(str(row[0]).casefold() for row in db.execute(
            "SELECT DISTINCT category FROM training_examples WHERE active=1"))
    return sorted(categories)


def _category_from_evidence(evidence: dict[str, Any]) -> str:
    findings = evidence.get("static_analysis", {}).get("findings", [])
    if findings:
        return str(findings[0].get("vulnerability_type") or "unknown").strip().casefold()
    features = evidence.get("features", {})
    for key, category in (
        ("tx_origin_usage", "tx_origin_auth"),
        ("selfdestruct_present", "unprotected_selfdestruct"),
        ("delegatecall_present", "delegatecall_injection"),
        ("timestamp_dependency", "timestamp_dependency"),
        ("integer_overflow_risk", "integer_overflow"),
        ("unchecked_return_value", "unchecked_return"),
    ):
        if features.get(key):
            return category
    if features.get("state_update_after_external_call") and features.get("external_call_present"):
        return "reentrancy"
    return "unknown"


def _signature_hash(category: str, features: dict[str, Any]) -> str:
    values = {}
    for key in FEATURE_KEYS:
        try:
            values[key] = float(features.get(key, 0) or 0)
        except (TypeError, ValueError):
            values[key] = 0.0
    canonical = json.dumps([category.casefold(), values], sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _base_has_signature(category: str, signature: str) -> bool:
    if not BASE_DATASET.exists():
        return False
    try:
        with BASE_DATASET.open(newline="", encoding="utf-8-sig") as fh:
            for row in csv.DictReader(fh):
                row_categories = {value.strip().casefold()
                                  for value in str(row.get("vulnerability_type", "")).split(";") if value.strip()}
                if category not in row_categories:
                    continue
                features = {}
                for key in FEATURE_KEYS:
                    try:
                        features[key] = float(row.get(key, 0) or 0)
                    except (TypeError, ValueError):
                        features[key] = 0
                if _signature_hash(category, features) == signature:
                    return True
    except OSError:
        return False
    return False


def record_analysis(contract_name: str, source_code: str, evidence: dict[str, Any],
                    category_hint: str | None = None) -> dict[str, Any]:
    """Persist every analysis and report whether its category is represented."""
    source_hash = hashlib.sha256(source_code.encode("utf-8", errors="replace")).hexdigest()
    detected_category = _category_from_evidence(evidence)
    category = detected_category if detected_category != "unknown" else (category_hint or detected_category).strip().casefold()
    features = evidence.get("features", {})
    signature_hash = _signature_hash(category, features)
    with _connect() as db:
        exact_duplicate = db.execute(
            "SELECT 1 FROM training_examples WHERE source_hash=? AND active=1", (source_hash,)
        ).fetchone() is not None
        represented = _base_has_signature(category, signature_hash) or db.execute(
            "SELECT 1 FROM training_examples WHERE signature_hash=? AND active=1 LIMIT 1", (signature_hash,)
        ).fetchone() is not None
        novelty = "exact_confirmed_example" if exact_duplicate else (
            "known_pattern" if represented else "new_pattern_candidate"
        )
        case_id = str(uuid.uuid4())
        classification = evidence.get("classification", {}).get("classification", "UNDETERMINED")
        features = evidence.get("features", {})
        db.execute("""INSERT INTO analysis_cases
            (case_id,source_hash,contract_name,source_code,category,signature_hash,features_json,evidence_json,
             initial_verdict,novelty_status,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)""", (
                case_id, source_hash, os.path.basename(contract_name), source_code, category, signature_hash,
                json.dumps(features, default=str), json.dumps(evidence, default=str),
                classification, novelty, _now(),
            ))
    return {"case_id": case_id, "source_hash": source_hash,
            "category": category, "novelty_status": novelty,
            "category_source": "analyzer" if detected_category != "unknown" else ("selected_sample" if category_hint else "unclassified"),
            "training_status": "awaiting_review"}


def list_cases() -> list[dict[str, Any]]:
    with _connect() as db:
        rows = db.execute("SELECT * FROM analysis_cases ORDER BY created_at DESC").fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["features"] = json.loads(item.pop("features_json"))
        item["evidence"] = json.loads(item.pop("evidence_json"))
        result.append(item)
    return result


def get_case(case_id: str) -> dict[str, Any] | None:
    return next((case for case in list_cases() if case["case_id"] == case_id), None)


def _build_training_frame(db: sqlite3.Connection):
    import pandas as pd

    if not BASE_DATASET.exists():
        raise FileNotFoundError(f"Base training dataset is missing: {BASE_DATASET}")
    base = pd.read_csv(BASE_DATASET)
    missing = [key for key in FEATURE_KEYS if key not in base.columns]
    if missing or "label" not in base.columns:
        raise ValueError(f"Base dataset lacks required training columns: {missing or ['label']}")
    frames = [base]
    for row in db.execute("SELECT features_json FROM training_examples WHERE active=1"):
        feature = json.loads(row[0])
        frames.append(pd.DataFrame([{key: feature.get(key, 0) for key in FEATURE_KEYS} | {"label": 1}]))
    return pd.concat(frames, ignore_index=True)


def _retrain(db: sqlite3.Connection) -> None:
    """Fit both existing binary estimators and replace their files atomically."""
    from ml.predictor import MLPredictor

    frame = _build_training_frame(db)
    if set(frame["label"].astype(int).unique()) != {0, 1}:
        raise ValueError("Retraining requires both vulnerable and secure examples.")
    predictor = MLPredictor()
    predictor.train(frame)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="feedback-model-") as staging:
        predictor.save(staging)
        for filename in ("logistic_regression.pkl", "random_forest.pkl"):
            os.replace(Path(staging) / filename, MODELS_DIR / filename)


def retrain_confirmed_examples() -> int:
    """Retry model fitting from the base data plus active confirmed feedback."""
    with _connect() as db:
        _retrain(db)
        db.execute("""UPDATE analysis_cases SET training_status='trained_confirmed_example'
            WHERE case_id IN (SELECT case_id FROM training_examples WHERE active=1)""")
        return int(db.execute("SELECT COUNT(*) FROM training_examples WHERE active=1").fetchone()[0])


def review_case(case_id: str, verdict: str, category: str, note: str = "") -> dict[str, Any]:
    """Store a human verdict and train only a confirmed, new category once."""
    verdict = verdict.strip().upper()
    category = category.strip().casefold()
    if verdict not in VERDICTS:
        raise ValueError(f"Unsupported verdict: {verdict}")
    if not category:
        raise ValueError("A vulnerability category is required for review.")
    with _connect() as db:
        row = db.execute("SELECT * FROM analysis_cases WHERE case_id=?", (case_id,)).fetchone()
        if row is None:
            raise KeyError("Analysis case was not found.")
        own_example = db.execute(
            "SELECT active FROM training_examples WHERE case_id=?", (case_id,)
        ).fetchone()
        own_active = bool(own_example and own_example[0])
        signature_hash = _signature_hash(category, json.loads(row["features_json"]))
        existing = db.execute(
            "SELECT 1 FROM training_examples WHERE (source_hash=? OR signature_hash=?) AND active=1 AND case_id<>? LIMIT 1",
            (row["source_hash"], signature_hash, case_id),
        ).fetchone()
        known = _base_has_signature(category, signature_hash) or existing is not None
        training_status = "excluded_refuted" if verdict == "REFUTED" else (
            "excluded_undetermined" if verdict == "UNDETERMINED" else
            "already_represented_no_retrain" if known else "confirmed_pending_retrain"
        )
        db.execute("""UPDATE analysis_cases SET category=?,signature_hash=?,final_verdict=?,review_note=?,
            training_status=?,reviewed_at=? WHERE case_id=?""",
                   (category, signature_hash, verdict, note, training_status, _now(), case_id))

        if verdict != "CONFIRMED_EXPLOITABLE" and own_active:
            db.execute("UPDATE training_examples SET active=0 WHERE case_id=?", (case_id,))
            db.commit()
            try:
                _retrain(db)
            except Exception:
                db.execute("UPDATE analysis_cases SET training_status='retrain_failed' WHERE case_id=?", (case_id,))
                db.commit()
                raise
            db.execute("UPDATE analysis_cases SET training_status='removed_from_training' WHERE case_id=?", (case_id,))
            return {"training_status": "removed_from_training", "category": category, "retrained": True}

        if verdict != "CONFIRMED_EXPLOITABLE" or known or own_active:
            if verdict == "CONFIRMED_EXPLOITABLE" and own_active:
                training_status = "trained_confirmed_example"
                db.execute("UPDATE analysis_cases SET training_status=? WHERE case_id=?", (training_status, case_id))
            return {"training_status": training_status, "category": category, "retrained": False}

        if own_example:
            db.execute("""UPDATE training_examples SET source_hash=?,category=?,signature_hash=?,
                features_json=?,active=1,created_at=? WHERE case_id=?""",
                       (row["source_hash"], category, signature_hash, row["features_json"], _now(), case_id))
        else:
            db.execute("""INSERT INTO training_examples
                (example_id,case_id,source_hash,category,signature_hash,features_json,label,active,created_at)
                VALUES (?,?,?,?,?,?,1,1,?)""", (
                    str(uuid.uuid4()), case_id, row["source_hash"], category, signature_hash,
                    row["features_json"], _now(),
                ))
        # Preserve the human verdict and queued positive example even if the
        # ML dependency or a model fit fails; the case can be retried later.
        db.commit()
        try:
            _retrain(db)
        except Exception:
            db.execute("UPDATE analysis_cases SET training_status='retrain_failed' WHERE case_id=?", (case_id,))
            db.commit()
            raise
        db.execute("UPDATE analysis_cases SET training_status='trained_confirmed_example' WHERE case_id=?", (case_id,))
        return {"training_status": "trained_confirmed_example", "category": category, "retrained": True}
