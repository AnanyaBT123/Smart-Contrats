"""Audit the consolidated corpus and produce a leakage-controlled re-evaluation.

The shipped split assigns ``split`` from a hash of ``split_group``, but the
corpus files currently on disk do not satisfy that rule: 95 split groups hold
rows on both sides of the split. This module rebuilds the split from the rule,
retrains candidate models on the repaired split, and reports the difference
against the shipped artifacts. All outputs go to the run directory; tracked
datasets, models and docs are never modified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pickle
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import (accuracy_score, balanced_accuracy_score,
                             confusion_matrix, f1_score, matthews_corrcoef,
                             precision_score, recall_score, roc_auc_score)
from sklearn.preprocessing import StandardScaler

from ml.predictor import DEFAULT_FEATURE_KEYS, MLPredictor
from static_analysis.analyzer import analyze_with_regex

ROOT = Path(__file__).resolve().parent.parent
CONSOLIDATED = ROOT / "datasets" / "consolidated"
EXTERNAL = ROOT / "datasets" / "external"
MODEL_DIR = ROOT / "ml" / "models"
SUMMARY_JSON = ROOT / "reports" / "ml_evaluation_audit" / "ML_EVALUATION_SUMMARY.json"
PAPER1_CSV = EXTERNAL / "paper1-annotated" / "csvs" / "sample_of_interest_with_code.csv"
TEST_FRACTION = 2  # 2 of 10 hash buckets, matching the documented 80/20 rule
SALT = ""


def _bucket(group: str, salt: str = SALT) -> str:
    digest = hashlib.sha256(f"{salt}{group}".encode("utf-8")).hexdigest()
    return "test" if int(digest[:8], 16) % 10 < TEST_FRACTION else "train"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_rows() -> list[dict]:
    path = CONSOLIDATED / "labeled_contract_features.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def metrics(y_true, y_pred, y_prob) -> dict:
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)
    y_prob = np.asarray(y_prob, dtype=float)
    both = len(set(y_true.tolist())) == 2
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "n": int(len(y_true)),
        "positive": int(y_true.sum()),
        "negative": int(len(y_true) - y_true.sum()),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 6),
        "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 6),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 6) if both else None,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def eligible_frame(rows: list[dict]) -> pd.DataFrame:
    records = []
    for row in rows:
        if not row.get("model_eligible"):
            continue
        features = row.get("features") or {}
        records.append({
            "content_sha256": row["content_sha256"],
            "split_group": row["split_group"],
            "split": row["split"],
            "label": int(row["label"]),
            "canonical_split": _bucket(row["split_group"]),
            "source_datasets": "|".join(sorted(row.get("source_datasets") or [])),
            **{key: float(features.get(key, 0) or 0) for key in DEFAULT_FEATURE_KEYS},
        })
    return pd.DataFrame(records)


def _write_stage(out: Path, name: str, payload: dict) -> dict:
    (out / f"{name}.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def _stage_done(out: Path, name: str) -> dict | None:
    path = out / f"{name}.json"
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return None


def integrity(out: Path, rows: list[dict], frame: pd.DataFrame) -> dict:
    summary = json.loads(SUMMARY_JSON.read_text(encoding="utf-8"))
    metadata = json.loads((MODEL_DIR / "consolidated_model_metadata.json").read_text(encoding="utf-8"))
    manifest = json.loads((CONSOLIDATED / "consolidation_manifest.json").read_text(encoding="utf-8"))
    train_csv = CONSOLIDATED / "train_features.csv"
    test_csv = CONSOLIDATED / "test_features.csv"

    checks = []

    def check(name: str, claimed, actual, source: str, status: str | None = None) -> None:
        if status is None:
            status = "match" if claimed == actual else "mismatch"
        checks.append({"check": name, "claimed": claimed, "actual": actual,
                       "source": source, "status": status})

    train = frame[frame["split"] == "train"]
    test = frame[frame["split"] == "test"]
    check("jsonl eligible rows", 3399, int(len(frame)),
          "ML_DATA_LEAKAGE_AUDIT.md / ML_EVALUATION_SUMMARY.json")
    check("train rows", summary["split"]["train_size"], int(len(train)), "ML_EVALUATION_SUMMARY.json")
    check("test rows", summary["split"]["test_size"], int(len(test)), "ML_EVALUATION_SUMMARY.json")
    check("train_features.csv rows", summary["split"]["train_size"],
          int(len(pd.read_csv(train_csv))), "train_features.csv")
    check("test_features.csv rows", summary["split"]["test_size"],
          int(len(pd.read_csv(test_csv))), "test_features.csv")
    check("training CSV SHA-256", metadata["training_data_sha256"], _sha256(train_csv),
          "consolidated_model_metadata.json")
    for name in ("random_forest.pkl", "logistic_regression.pkl"):
        claimed = summary["model"]["saved_model_sha256"][name]
        actual = _sha256(MODEL_DIR / name)
        check(f"saved model {name} SHA-256", claimed, actual, "ML_EVALUATION_SUMMARY.json")
    check("category model SHA-256", metadata.get("category_model_sha256", "n/a"),
          _sha256(MODEL_DIR / "category_model.pkl"), "consolidated_model_metadata.json",
          status="skipped")

    rule_violations = int((frame["split"] != frame["canonical_split"]).sum())
    strict_violations = int(sum(1 for row in rows if row.get("model_eligible")
                                and row["split"] != _bucket(row["split_group"])))
    crossings = sorted({group for group, sides in
                        ((g, {r["split"] for r in rows if r.get("model_eligible")
                              and r["split_group"] == g}) for g in frame["split_group"])
                        if len(sides) > 1})
    check("split_group overlap claimed by audit", 0, len(crossings),
          "ML_DATA_LEAKAGE_AUDIT.md", status="mismatch" if crossings else "match")

    dataset_of = {}
    for row in rows:
        if row.get("model_eligible"):
            for dataset in row.get("source_datasets") or []:
                dataset_of.setdefault(dataset, set()).add(row["split_group"])
    crossing_by_dataset = Counter()
    for row in rows:
        if row.get("model_eligible") and row["split_group"] in crossings:
            for dataset in row.get("source_datasets") or []:
                crossing_by_dataset[dataset] += 1

    return _write_stage(out, "integrity", {
        "generated": _now(),
        "checks": checks,
        "mismatches": [c for c in checks if c["status"] == "mismatch"],
        "split_rule": {
            "rule": "int(SHA256(split_group)[:8], 16) % 10 < 2 -> test",
            "violating_eligible_rows": rule_violations,
            "violating_rows_any_status": strict_violations,
            "crossing_split_groups": len(crossings),
            "crossing_rows_by_dataset": dict(crossing_by_dataset),
            "train_size": int(len(train)),
            "test_size": int(len(test)),
            "train_label_counts": {str(k): int(v) for k, v in train["label"].value_counts().items()},
            "test_label_counts": {str(k): int(v) for k, v in test["label"].value_counts().items()},
        },
        "manifest_counts": {
            "registry_records": manifest.get("registry_records"),
            "supervised_eligible_unique_contracts": manifest.get("supervised_eligible_unique_contracts"),
        },
        "corpus_sha256": {
            "labeled_contract_features.jsonl": _sha256(CONSOLIDATED / "labeled_contract_features.jsonl"),
            "train_features.csv": _sha256(train_csv),
            "test_features.csv": _sha256(test_csv),
        },
    })


def rebuild(out: Path, rows: list[dict], frame: pd.DataFrame) -> dict:
    frame = frame.copy()
    frame["split"] = frame["canonical_split"]
    train = frame[frame["split"] == "train"]
    test = frame[frame["split"] == "test"]
    train.to_csv(out / "train_features.csv", index=False)
    test.to_csv(out / "test_features.csv", index=False)
    assert not set(train["split_group"]) & set(test["split_group"])
    return _write_stage(out, "rebuild", {
        "generated": _now(),
        "rule": "same hash rule applied to the consolidated increase group identity",
        "train_size": int(len(train)),
        "test_size": int(len(test)),
        "train_label_counts": {str(k): int(v) for k, v in train["label"].value_counts().items()},
        "test_label_counts": {str(k): int(v) for k, v in test["label"].value_counts().items()},
        "split_group_overlap": len(set(train["split_group"]) & set(test["split_group"])),
        "content_sha256_overlap": len(set(train["content_sha256"]) & set(test["content_sha256"])),
        "test_positive_share": round(float(test["label"].mean()), 4),
        "outputs": ["train_features.csv", "test_features.csv"],
    })


def saved_eval(out: Path, frame: pd.DataFrame) -> dict:
    shipped_test = pd.read_csv(CONSOLIDATED / "test_features.csv")
    repaired_test = frame[frame["split_repaired"] == "test"]
    per_dataset = {}
    for dataset in sorted({d for value in repaired_test["source_datasets"]
                           for d in value.split("|") if d}):
        subset = repaired_test[repaired_test["source_datasets"]
                               .str.contains(re.escape(dataset), regex=True)]
        if subset.empty:
            continue
        per_dataset[dataset] = _predict_saved_frame(subset)
    return _write_stage(out, "saved_eval", {
        "generated": _now(),
        "model": "shipped ml/models random_forest.pkl / logistic_regression.pkl",
        "shipped_split": _predict_saved_frame(shipped_test),
        "repaired_split": _predict_saved_frame(repaired_test),
        "per_dataset_repaired": per_dataset,
    })


def _predict_saved_frame(frame: pd.DataFrame) -> dict[str, dict]:
    predictor = MLPredictor.load(str(MODEL_DIR))
    X = frame[[key for key in DEFAULT_FEATURE_KEYS]].values.astype(float)
    y_true = frame["label"].values.astype(int)
    result = {}
    for name, estimator in (("logistic_regression", predictor.lr_model),
                            ("random_forest", predictor.rf_model)):
        # Saved estimators are full Pipelines with their own scaler step.
        prob = estimator.predict_proba(X)[:, 1]
        result[name] = metrics(y_true, (prob > 0.5).astype(int), prob)
    return result


def _fit(frame: pd.DataFrame, seed: int = 42) -> dict[str, object]:
    scaler = StandardScaler()
    X = scaler.fit_transform(frame[[key for key in DEFAULT_FEATURE_KEYS]].values.astype(float))
    y = frame["label"].values.astype(int)
    rf = RandomForestClassifier(n_estimators=100, random_state=seed, class_weight="balanced")
    lr = LogisticRegression(random_state=seed, max_iter=1000, class_weight="balanced")
    rf.fit(X, y)
    lr.fit(X, y)
    return {"scaler": scaler, "random_forest": rf, "logistic_regression": lr}


def _score(bundle: dict[str, object], frame: pd.DataFrame) -> dict[str, dict]:
    X = bundle["scaler"].transform(frame[[key for key in DEFAULT_FEATURE_KEYS]].values.astype(float))
    y_true = frame["label"].values.astype(int)
    result = {}
    for name in ("logistic_regression", "random_forest"):
        estimator = bundle[name]
        prob = estimator.predict_proba(X)[:, 1]
        result[name] = metrics(y_true, (prob > 0.5).astype(int), prob)
    return result


def candidate(out: Path, frame: pd.DataFrame, integrity_result: dict) -> dict:
    train = frame[frame["split_repaired"] == "train"]
    test = frame[frame["split_repaired"] == "test"]
    bundle = _fit(train)
    scores = _score(bundle, test)
    per_dataset = {}
    for dataset in sorted({d for value in test["source_datasets"] for d in value.split("|") if d}):
        subset = test[test["source_datasets"].str.contains(re.escape(dataset), regex=True)]
        if subset.empty:
            continue
        per_dataset[dataset] = _score(bundle, subset)["random_forest"]

    rng = np.random.default_rng(42)
    y_true = test["label"].values.astype(int)
    X = bundle["scaler"].transform(test[[key for key in DEFAULT_FEATURE_KEYS]].values.astype(float))
    prob = bundle["random_forest"].predict_proba(X)[:, 1]
    pred = (prob > 0.5).astype(int)
    bootstrap = {}
    for name, preds in (("random_forest", pred), ("logistic_regression",
                        bundle["logistic_regression"].predict_proba(X)[:, 1] > 0.5)):
        values = []
        for _ in range(2000):
            idx = rng.integers(0, len(y_true), len(y_true))
            values.append(f1_score(y_true[idx], preds[idx], zero_division=0))
        bootstrap[name] = {"f1_mean": round(float(np.mean(values)), 6),
                           "f1_p2_5": round(float(np.percentile(values, 2.5)), 6),
                           "f1_p97_5": round(float(np.percentile(values, 97.5)), 6)}

    seed_sensitivity = {}
    for salt in range(20):
        salted = frame.copy()
        salted["split"] = [_bucket(group, f"{salt}:") for group in salted["split_group"]]
        tr = salted[salted["split"] == "train"]
        te = salted[salted["split"] == "test"]
        scores_seed = _score(_fit(tr, seed=salt), te)["random_forest"]
        seed_sensitivity[str(salt)] = {"test_size": int(len(te)), "f1": scores_seed["f1"],
                                       "accuracy": scores_seed["accuracy"],
                                       "roc_auc": scores_seed["roc_auc"]}
    f1s = [value["f1"] for value in seed_sensitivity.values()]
    aucs = [value["roc_auc"] for value in seed_sensitivity.values() if value["roc_auc"] is not None]

    models_dir = out / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    with (models_dir / "candidate_models.pkl").open("wb") as stream:
        pickle.dump(bundle, stream, protocol=pickle.HIGHEST_PROTOCOL)

    return _write_stage(out, "candidate", {
        "generated": _now(),
        "fit_on": "repaired train split",
        "evaluation": scores,
        "per_dataset": per_dataset,
        "bootstrap_f1": bootstrap,
        "seed_sensitivity": {
            "runs": seed_sensitivity,
            "f1_min": round(min(f1s), 6),
            "f1_median": round(float(np.median(f1s)), 6),
            "f1_max": round(max(f1s), 6),
            "roc_auc_min": round(min(aucs), 6) if aucs else None,
            "roc_auc_max": round(max(aucs), 6) if aucs else None,
        },
        "candidate_model_sha256": _sha256(models_dir / "candidate_models.pkl"),
        "shipped_split_violations_before_repair": integrity_result["split_rule"]["violating_eligible_rows"],
    })


def leave_one_dataset_out(out: Path, frame: pd.DataFrame) -> dict:
    result = {}
    train_pool = frame[frame["split_repaired"] == "train"]
    test_pool = frame[frame["split_repaired"] == "test"]
    for dataset in sorted({d for value in frame["source_datasets"] for d in value.split("|") if d}):
        train_subset = train_pool[~train_pool["source_datasets"].str.contains(re.escape(dataset), regex=True)]
        test_subset = test_pool[test_pool["source_datasets"].str.contains(re.escape(dataset), regex=True)]
        if train_subset.empty or test_subset.empty:
            result[dataset] = {"status": "not evaluable (empty train or test side)"}
            continue
        if len(set(train_subset["label"].unique())) < 2:
            result[dataset] = {"status": "train side lacks one class", "test_size": int(len(test_subset))}
            continue
        scores = _score(_fit(train_subset), test_subset)["random_forest"]
        result[dataset] = {"held_out_size": int(len(test_subset)),
                           "held_out_positive": int(test_subset["label"].sum()),
                           "accuracy": scores["accuracy"], "recall": scores["recall"],
                           "precision": scores["precision"], "f1": scores["f1"],
                           "roc_auc": scores["roc_auc"],
                           "note": "Precision/ROC-AUC are undefined or optimistic when the held-out cohort has no negatives."}
    return _write_stage(out, "lodo", {"generated": _now(), "train_excludes": "one dataset",
                                      "results": result})


def category_eval(out: Path) -> dict:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.multiclass import OneVsRestClassifier
    from sklearn.preprocessing import MultiLabelBinarizer
    from ml.category_classifier import strip_solidity_comments
    from ml.train_category_model import _canonical_category, build_training_rows

    texts, label_sets, hashes, _ = build_training_rows()
    split_of = {}
    for row in load_rows():
        if row.get("model_eligible"):
            split_of[row["content_sha256"]] = _bucket(row["split_group"])
    supports = Counter(label for labels in label_sets for label in labels)
    kept = sorted(label for label, count in supports.items() if count >= 1)
    binarizer = MultiLabelBinarizer(classes=kept)
    y = binarizer.fit_transform([{_canonical_category(x) for x in labels} & set(kept) for labels in label_sets])
    train_idx = [i for i, digest in enumerate(hashes) if split_of.get(digest) == "train"]
    test_idx = [i for i, digest in enumerate(hashes) if split_of.get(digest) == "test"]
    if not train_idx or not test_idx:
        return _write_stage(out, "category", {"status": "skipped: empty category split"})
    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 4), min_df=2,
                                 max_features=60_000, sublinear_tf=True,
                                 strip_accents="unicode", dtype=np.float32)
    vectorizer.fit([strip_solidity_comments(texts[i]) for i in train_idx])
    X_train = vectorizer.transform([strip_solidity_comments(texts[i]) for i in train_idx])
    X_test = vectorizer.transform([strip_solidity_comments(texts[i]) for i in test_idx])
    classifier = OneVsRestClassifier(SGDClassifier(loss="log_loss", max_iter=1000,
                                                   tol=1e-3, random_state=42, average=True))
    classifier.fit(X_train, y[train_idx])
    prob = classifier.predict_proba(X_test)
    truth = y[test_idx]
    threshold = 0.2
    pred = (prob >= threshold).astype(int)
    per_category = {}
    for index, label in enumerate(kept):
        truth_col = truth[:, index]
        pred_col = pred[:, index]
        tp = int(((pred_col == 1) & (truth_col == 1)).sum())
        fp = int(((pred_col == 1) & (truth_col == 0)).sum())
        fn = int(((pred_col == 0) & (truth_col == 1)).sum())
        per_category[label] = {
            "support": int(truth_col.sum()),
            "predicted": int(pred_col.sum()),
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "f1": round(2 * tp / (2 * tp + fp + fn), 4) if 2 * tp + fp + fn else None,
        }
    return _write_stage(out, "category", {
        "generated": _now(),
        "train_rows": len(train_idx),
        "test_rows": len(test_idx),
        "categories": len(kept),
        "threshold": threshold,
        "micro": {"precision": round(float(precision_score(truth, pred, average="micro", zero_division=0)), 4),
                  "recall": round(float(recall_score(truth, pred, average="micro", zero_division=0)), 4),
                  "f1": round(float(f1_score(truth, pred, average="micro", zero_division=0)), 4)},
        "macro": {"precision": round(float(precision_score(truth, pred, average="macro", zero_division=0)), 4),
                  "recall": round(float(recall_score(truth, pred, average="macro", zero_division=0)), 4),
                  "f1": round(float(f1_score(truth, pred, average="macro", zero_division=0)), 4)},
        "per_category": per_category,
        "caveat": "Absence of a category tag in the source annotations is not a reliable negative; per-category recall is a lower bound.",
    })


def _paper_sources() -> dict[str, str]:
    import csv
    if not PAPER1_CSV.is_file():
        return {}
    csv.field_size_limit(100_000_000)
    with PAPER1_CSV.open(encoding="utf-8-sig", newline="") as stream:
        return {str(row.get("contract") or ""): row.get("contract_code") or ""
                for row in csv.DictReader(stream)}


def _source_for(row: dict, paper: dict[str, str]) -> str | None:
    for ref in row.get("source_records", []):
        dataset = ref.get("dataset_id")
        if dataset == "paper1-annotated":
            code = paper.get(str(ref.get("record_id") or ""))
        elif dataset:
            path = EXTERNAL / dataset / PurePosixPath(ref.get("source_path") or "")
            try:
                code = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                code = None
        else:
            code = None
        if code:
            return code
    return None


def static_eval(out: Path) -> dict:
    test_rows = [row for row in load_rows() if row.get("model_eligible")
                 and _bucket(row["split_group"]) == "test"]
    paper = _paper_sources()
    labels, predicted, skipped = [], [], 0
    finding_type_counts = Counter()
    started = time.monotonic()
    for row in test_rows:
        source = _source_for(row, paper)
        if source is None:
            skipped += 1
            continue
        result = analyze_with_regex(source, f"{row['content_sha256'][:12]}.sol")
        findings = result.get("findings") or []
        for finding in findings:
            finding_type_counts[str(finding.get("type"))] += 1
        labels.append(int(row["label"]))
        predicted.append(1 if findings else 0)
    return _write_stage(out, "static", {
        "generated": _now(),
        "tool": "static_analysis.analyzer.analyze_with_regex (Slither unavailable)",
        "evaluated_rows": len(labels),
        "rows_without_source": skipped,
        "metrics": metrics(labels, predicted, predicted) if labels else None,
        "finding_types": dict(finding_type_counts.most_common()),
        "wall_seconds": round(time.monotonic() - started, 2),
        "caveat": "Regex heuristics are a weak baseline, not a Slither-grade detector; findings are not vulnerability verdicts.",
    })


def manifest(out: Path) -> dict:
    import platform
    import sklearn
    return _write_stage(out, "manifest", {
        "generated": _now(),
        "git_commit": _git_head(),
        "python": platform.python_version(),
        "scikit_learn": sklearn.__version__,
        "dataset_hashes": {
            path.name: _sha256(path)
            for path in (CONSOLIDATED / "labeled_contract_features.jsonl",
                         CONSOLIDATED / "train_features.csv",
                         CONSOLIDATED / "test_features.csv")
        },
        "model_hashes": {path.name: _sha256(path) for path in sorted(MODEL_DIR.glob("*.pkl"))},
    })


def _git_head() -> str | None:
    head = ROOT / ".git" / "HEAD"
    try:
        ref = head.read_text(encoding="utf-8").strip()
        if ref.startswith("ref: "):
            return (ROOT / ".git" / ref[5:].strip()).read_text(encoding="utf-8").strip()
        return ref
    except OSError:
        return None


def summary(out: Path) -> dict:
    names = ["manifest", "integrity", "rebuild", "saved_eval", "candidate", "lodo", "category", "static"]
    data = {name: _stage_done(out, name) for name in names}
    missing = [name for name, value in data.items() if value is None]
    if missing:
        return _write_stage(out, "summary", {"status": "incomplete stages", "missing": missing})
    integ = data["integrity"]
    cand = data["candidate"]
    saved = data["saved_eval"]
    lines = [
        "# Consolidated Corpus Audit",
        "",
        f"Generated: {_now()}",
        "",
        "## Integrity: documented claims vs. files on disk",
        "",
        "| Check | Claimed | Actual | Status |",
        "|---|---:|---:|---|",
    ]
    for check in integ["checks"]:
        if check["status"] == "skipped":
            continue
        claimed = check["claimed"]
        actual = check["actual"]
        if isinstance(claimed, str) and len(claimed) > 20:
            claimed = f"`{claimed[:12]}…`"
        if isinstance(actual, str) and len(actual) > 20:
            actual = f"`{actual[:12]}…`"
        lines.append(f"| {check['check']} | {claimed} | {actual} | {check['status']} |")
    rule = integ["split_rule"]
    lines += [
        "",
        "## Split rule compliance",
        "",
        f"- Eligible rows whose `split` contradicts the hash rule of their own `split_group`: {rule['violating_eligible_rows']} of {rule['train_size'] + rule['test_size']}",
        f"- `split_group` values present on both sides of the split: {rule['crossing_split_groups']}",
        f"- Crossing rows by dataset: `{rule['crossing_rows_by_dataset']}`",
        "",
        "The shipped split is not group-safe under the rule it documents, so metrics measured on it",
        "include related-source leakage. Repaired split below applies the rule directly to the",
        "consolidated group identity.",
        "",
        "## Repaired split",
        "",
        f"- Train {data['rebuild']['train_size']} {data['rebuild']['train_label_counts']}",
        f"- Test {data['rebuild']['test_size']} {data['rebuild']['test_label_counts']}",
        f"- split_group overlap {data['rebuild']['split_group_overlap']}, content hash overlap {data['rebuild']['content_sha256_overlap']}",
        "",
        "## Shipped models",
        "",
        "| Split | Model | Accuracy | Balanced acc. | MCC | Precision | Recall | F1 | ROC-AUC |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for split_name, split_metrics in (("shipped", saved["shipped_split"]),
                                      ("repaired", saved["repaired_split"])):
        for model_name, value in split_metrics.items():
            lines.append(f"| {split_name} | {model_name} | {value['accuracy']} | {value['balanced_accuracy']} | "
                         f"{value['mcc']} | {value['precision']} | {value['recall']} | {value['f1']} | {value['roc_auc']} |")
    positives = data["rebuild"]["test_label_counts"].get("1", 0)
    negatives = data["rebuild"]["test_label_counts"].get("0", 0)
    baseline_pred = [1] * (positives + negatives)
    baseline_true = [1] * positives + [0] * negatives
    base = metrics(baseline_true, baseline_pred, baseline_pred)
    lines += [
        f"| repaired | majority 'always vulnerable' | {base['accuracy']} | {base['balanced_accuracy']} | "
        f"{base['mcc']} | {base['precision']} | {base['recall']} | {base['f1']} | n/a |",
        "",
        "A model that predicts 'vulnerable' for every contract scores F1 "
        f"{base['f1']} on this test set because {positives} of {positives + negatives} labels are positive. "
        "Read F1 alongside balanced accuracy, MCC and ROC-AUC.",
        "",
        "## Candidate retrain on repaired split",
        "",
        "| Model | Accuracy | Balanced acc. | MCC | Precision | Recall | F1 | ROC-AUC | TN | FP | FN | TP |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for model_name, value in cand["evaluation"].items():
        cm = value["confusion_matrix"]
        lines.append(f"| {model_name} | {value['accuracy']} | {value['balanced_accuracy']} | {value['mcc']} | "
                     f"{value['precision']} | {value['recall']} | "
                     f"{value['f1']} | {value['roc_auc']} | {cm['tn']} | {cm['fp']} | {cm['fn']} | {cm['tp']} |")
    boot = cand["bootstrap_f1"]["random_forest"]
    seeds = cand["seed_sensitivity"]
    lines += [
        "",
        f"Random Forest F1 bootstrap 95% interval: [{boot['f1_p2_5']}, {boot['f1_p97_5']}] (mean {boot['f1_mean']}).",
        f"Split-salt sensitivity over {len(seeds['runs'])} alternate hash salts: F1 {seeds['f1_min']}–{seeds['f1_max']} "
        f"(median {seeds['f1_median']}), ROC-AUC {seeds['roc_auc_min']}–{seeds['roc_auc_max']}.",
        "",
        "## Per-dataset (repaired test split, candidate model)",
        "",
        "| Dataset | n | Accuracy | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for dataset, value in cand["per_dataset"].items():
        lines.append(f"| {dataset} | {value['n']} | {value['accuracy']} | {value['precision']} | "
                     f"{value['recall']} | {value['f1']} |")
    lines += [
        "",
        "## Leave-one-dataset-out (candidate model)",
        "",
        "| Held-out dataset | n | Positive | Accuracy | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for dataset, value in data["lodo"]["results"].items():
        if "status" in value:
            lines.append(f"| {dataset} | - | - | - | - | - | {value['status']} |")
            continue
        lines.append(f"| {dataset} | {value['held_out_size']} | {value['held_out_positive']} | "
                     f"{value['accuracy']} | {value['precision']} | {value['recall']} | {value['f1']} |")
    lines += ["", "- " + data["lodo"]["results"][next(iter(data["lodo"]["results"]))].get(
        "note", "Held-out cohorts without negatives cannot measure precision or false positives.")]
    cat = data["category"]
    lines += [
        "",
        "## Category tagger (grouped split)",
        "",
    ]
    if "micro" in cat:
        lines += [
            f"- Train {cat['train_rows']} / test {cat['test_rows']} rows, {cat['categories']} categories at threshold {cat['threshold']}",
            f"- Micro precision {cat['micro']['precision']}, recall {cat['micro']['recall']}, F1 {cat['micro']['f1']}",
            f"- Macro precision {cat['macro']['precision']}, recall {cat['macro']['recall']}, F1 {cat['macro']['f1']}",
            "- " + cat["caveat"],
        ]
    else:
        lines.append(f"- {cat.get('status')}")
    static = data["static"]
    lines += [
        "",
        "## Static analyzer comparison",
        "",
        f"- Evaluated rows {static['evaluated_rows']}, rows without readable source {static['rows_without_source']}",
    ]
    if static.get("metrics"):
        value = static["metrics"]
        lines.append(f"- Accuracy {value['accuracy']}, precision {value['precision']}, recall {value['recall']}, F1 {value['f1']}")
    lines.append("- " + static["caveat"])
    (out / "AUDIT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return _write_stage(out, "summary", {"status": "ok", "report": "AUDIT.md"})


def main() -> dict:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(ROOT / "reports" / f"audit_{datetime.now():%Y%m%d}"))
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--stages", default="all")
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    selected = None if args.stages == "all" else {name.strip() for name in args.stages.split(",")}

    def skipped(name: str) -> bool:
        return args.resume and _stage_done(out, name) is not None

    rows = load_rows()
    frame = eligible_frame(rows)
    frame["split_repaired"] = frame["canonical_split"]
    started = time.monotonic()
    result = {}
    if selected is None or "manifest" in selected:
        result["manifest"] = manifest(out) if not skipped("manifest") else _stage_done(out, "manifest")
    if selected is None or "integrity" in selected:
        result["integrity"] = integrity(out, rows, frame) if not skipped("integrity") else _stage_done(out, "integrity")
    if selected is None or "rebuild" in selected:
        result["rebuild"] = rebuild(out, rows, frame) if not skipped("rebuild") else _stage_done(out, "rebuild")
    if selected is None or "saved_eval" in selected:
        result["saved_eval"] = saved_eval(out, frame) if not skipped("saved_eval") else _stage_done(out, "saved_eval")
    if selected is None or "candidate" in selected:
        result["candidate"] = (candidate(out, frame, result.get("integrity") or _stage_done(out, "integrity"))
                               if not skipped("candidate") else _stage_done(out, "candidate"))
    if selected is None or "lodo" in selected:
        result["lodo"] = leave_one_dataset_out(out, frame) if not skipped("lodo") else _stage_done(out, "lodo")
    if selected is None or "category" in selected:
        result["category"] = category_eval(out) if not skipped("category") else _stage_done(out, "category")
    if selected is None or "static" in selected:
        result["static"] = static_eval(out) if not skipped("static") else _stage_done(out, "static")
    result["summary"] = summary(out)
    result["wall_seconds"] = round(time.monotonic() - started, 2)
    print(json.dumps({"out": str(out), "stages": sorted(result)}, indent=2))
    return result


if __name__ == "__main__":
    main()
