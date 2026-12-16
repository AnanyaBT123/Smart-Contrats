"""Fit the multi-label category tagger from source-backed dataset annotations.

The two non-trainable research cohorts (unlabeled SmartBugs Wild and SCONE
records without local source code) are recorded in metadata, never relabeled.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import pickle
from collections import Counter
from pathlib import Path, PurePosixPath

import numpy as np
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.multiclass import OneVsRestClassifier
from sklearn.preprocessing import MultiLabelBinarizer
from ml.category_classifier import strip_solidity_comments

ROOT = Path(__file__).resolve().parent.parent
EXT = ROOT / "datasets" / "external"
ROWS = ROOT / "datasets" / "consolidated" / "labeled_contract_features.jsonl"
MODEL_DIR = ROOT / "ml" / "models"
MODEL_PATH = MODEL_DIR / "category_model.pkl"
METADATA_PATH = MODEL_DIR / "category_model_metadata.json"
MIN_POSITIVES = 5
TRAINABLE_DATASETS = {"paper1-annotated", "DAppSCAN", "SolidiFI-benchmark", "smartbugs-curated"}
WILD_MANIFEST = ROOT / "datasets" / "normalized" / "smartbugs_wild.jsonl"
CATEGORY_ALIASES = {
    "re_erntrancy": "reentrancy",
    "re+ac0_erntrancy": "reentrancy",
    "swc_107_reentrancy": "reentrancy",
    "denial_service": "denial_of_service",
    "swc_116_block values as a proxy for time": "time_manipulation",
    "timestamp_dependency": "time_manipulation",
    "overflow_underflow": "arithmetic",
    "swc_101_integer overflow and underflow": "arithmetic",
    "unchecked_low_calls": "unchecked_low_level_calls",
    "unchecked_send": "unchecked_low_level_calls",
    "swc_104_unchecked call return value": "unchecked_low_level_calls",
    "tx.origin": "tx_origin_auth",
    "swc_115_authorization through tx.origin": "tx_origin_auth",
    "tod": "transaction_order_dependence",
    "swc_114_transaction order dependence": "transaction_order_dependence",
}


def _canonical_category(value: str) -> str:
    normalized = value.strip().casefold()
    return CATEGORY_ALIASES.get(normalized, normalized)


def _source_map() -> dict[str, str]:
    csv.field_size_limit(100_000_000)
    path = EXT / "paper1-annotated" / "csvs" / "sample_of_interest_with_code.csv"
    with path.open(encoding="utf-8-sig", newline="") as stream:
        paper = {str(row.get("contract") or ""): row.get("contract_code") or ""
                 for row in csv.DictReader(stream)}
    sources: dict[str, str] = {}
    for line in ROWS.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if not row.get("model_eligible"):
            continue
        code = None
        for ref in row.get("source_records", []):
            dataset = ref.get("dataset_id")
            if dataset not in TRAINABLE_DATASETS:
                continue
            if dataset == "paper1-annotated":
                code = paper.get(str(ref.get("record_id") or ""))
            else:
                source_path = EXT / dataset / PurePosixPath(ref.get("source_path") or "")
                try:
                    code = source_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    code = None
            if code:
                break
        if code:
            digest = hashlib.sha256(code.encode("utf-8", errors="replace")).hexdigest()
            if digest != row["content_sha256"]:
                raise ValueError(f"Source hash mismatch for {row['content_sha256']}")
            sources[row["content_sha256"]] = code
    return sources


def build_training_rows() -> tuple[list[str], list[set[str]], list[str], Counter[str]]:
    sources = _source_map()
    text, label_sets, hashes = [], [], []
    source_counts: Counter[str] = Counter()
    for line in ROWS.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        digest = row.get("content_sha256")
        if not row.get("model_eligible") or digest not in sources:
            continue
        categories = {_canonical_category(str(value))
                      for value in row.get("vulnerability_categories", [])
                      if str(value).strip() and str(value).strip().casefold() not in {"unmapped", "other"}}
        if not categories:
            # Secure or category-unmapped rows must not be fabricated as a
            # known vulnerability category.
            continue
        text.append(strip_solidity_comments(sources[digest]))
        label_sets.append(categories)
        hashes.append(digest)
        source_counts.update(row.get("source_datasets", []))
    return text, label_sets, hashes, source_counts


def adapt_tfidf_to_wild_corpus(vectorizer: TfidfVectorizer, labeled_texts: list[str]) -> dict:
    """Use every available Wild contract as unlabeled IDF/domain-adaptation data.

    The category vocabulary is learned from the four labeled sources, while
    document frequencies are estimated from labeled text plus the unlabeled
    Wild corpus. No Wild vulnerability label is synthesized.
    """
    if not WILD_MANIFEST.is_file():
        raise FileNotFoundError(f"SmartBugs Wild manifest is missing: {WILD_MANIFEST}")
    counter = CountVectorizer(
        analyzer="char", ngram_range=(3, 4), min_df=1,
        vocabulary=vectorizer.vocabulary_, binary=True,
        strip_accents="unicode",
    )
    document_frequency = np.zeros(len(vectorizer.vocabulary_), dtype=np.int64)
    labeled_count = 0
    for start in range(0, len(labeled_texts), 128):
        matrix = counter.transform(labeled_texts[start:start + 128])
        document_frequency += np.asarray(matrix.getnnz(axis=0)).ravel()
        labeled_count += matrix.shape[0]

    wild_total = 0
    wild_used = 0
    wild_missing = 0
    batch: list[str] = []

    def consume_batch() -> None:
        nonlocal wild_used
        if not batch:
            return
        matrix = counter.transform(batch)
        document_frequency[:] += np.asarray(matrix.getnnz(axis=0)).ravel()
        wild_used += matrix.shape[0]
        batch.clear()

    with WILD_MANIFEST.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if row.get("record_kind") != "contract":
                continue
            wild_total += 1
            rel = row.get("source_path")
            if not rel:
                wild_missing += 1
                continue
            try:
                source_path = (EXT / "smartbugs-wild" / PurePosixPath(rel)).resolve()
                source_path_text = str(source_path)
                if os.name == "nt" and not source_path_text.startswith("\\\\?\\"):
                    source_path_text = "\\\\?\\" + source_path_text.replace("/", "\\")
                with open(source_path_text, "r", encoding="utf-8", errors="replace") as source_stream:
                    source = source_stream.read()
            except OSError:
                wild_missing += 1
                continue
            source = strip_solidity_comments(source)
            if not source.strip():
                wild_missing += 1
                continue
            batch.append(source)
            if len(batch) >= 128:
                consume_batch()
    consume_batch()
    total_docs = labeled_count + wild_used
    vectorizer.idf_ = np.log((1.0 + total_docs) / (1.0 + document_frequency)) + 1.0
    return {
        "wild_contract_records": wild_total,
        "wild_source_documents_used": wild_used,
        "wild_source_files_missing_or_empty": wild_missing,
        "idf_document_count": total_docs,
        "unlabeled_usage": "IDF/domain adaptation only; no vulnerability/category labels were assigned",
    }


def _fit(texts: list[str], labels: list[set[str]], kept: list[str]) -> dict:
    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 4), min_df=2,
                                 max_features=60_000, sublinear_tf=True,
                                 strip_accents="unicode", dtype=np.float32)
    vectorizer.fit(texts)
    X = vectorizer.transform(texts)
    binarizer = MultiLabelBinarizer(classes=kept)
    y = binarizer.fit_transform(labels)
    classifier = OneVsRestClassifier(
        SGDClassifier(loss="log_loss", max_iter=1000, tol=1e-3,
                      class_weight=None, random_state=42, average=True)
    )
    classifier.fit(X, y)
    return {"vectorizer": vectorizer, "classifier": classifier, "labels": kept}


def _evaluate(bundle: dict, test_texts: list[str],
              test_labels: list[set[str]], threshold: float) -> dict:
    """Multi-label metrics on a held-out split at the shipped threshold."""
    X = bundle["vectorizer"].transform(test_texts)
    labels = bundle["labels"]
    proba = bundle["classifier"].predict_proba(X)
    true_matrix = MultiLabelBinarizer(classes=labels).fit_transform(test_labels)
    pred_matrix = (proba >= threshold).astype(int)

    from sklearn.metrics import f1_score, precision_score, recall_score
    per_label = {}
    for index, label in enumerate(labels):
        support = int(true_matrix[:, index].sum())
        if not support:
            continue
        per_label[label] = {
            "support": support,
            "precision": round(float(precision_score(true_matrix[:, index], pred_matrix[:, index], zero_division=0)), 4),
            "recall": round(float(recall_score(true_matrix[:, index], pred_matrix[:, index], zero_division=0)), 4),
            "f1": round(float(f1_score(true_matrix[:, index], pred_matrix[:, index], zero_division=0)), 4),
        }
    return {
        "threshold": threshold,
        "test_rows": len(test_texts),
        "micro_f1": round(float(f1_score(true_matrix, pred_matrix, average="micro", zero_division=0)), 4),
        "micro_precision": round(float(precision_score(true_matrix, pred_matrix, average="micro", zero_division=0)), 4),
        "micro_recall": round(float(recall_score(true_matrix, pred_matrix, average="micro", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(true_matrix, pred_matrix, average="macro", zero_division=0)), 4),
        "per_label": per_label,
    }


def train() -> dict:
    texts, label_sets, hashes, source_counts = build_training_rows()
    supports = Counter(label for labels in label_sets for label in labels)
    kept = sorted(label for label, count in supports.items() if count >= MIN_POSITIVES)
    if not texts or not kept:
        raise RuntimeError("No category labels have sufficient source-backed support")
    kept_set = set(kept)
    filtered_labels = [set(labels) & kept_set for labels in label_sets]
    keep = [i for i, labels in enumerate(filtered_labels) if labels]
    texts = [texts[i] for i in keep]
    hashes = [hashes[i] for i in keep]
    filtered_labels = [filtered_labels[i] for i in keep]

    rng = np.random.RandomState(42)
    order = rng.permutation(len(texts))
    test_size = max(1, int(round(0.2 * len(order))))
    test_idx = set(order[:test_size].tolist())
    train_texts = [texts[i] for i in range(len(texts)) if i not in test_idx]
    train_labels = [filtered_labels[i] for i in range(len(texts)) if i not in test_idx]
    eval_texts = [texts[i] for i in sorted(test_idx)]
    eval_labels = [filtered_labels[i] for i in sorted(test_idx)]

    threshold = 0.2
    eval_bundle = _fit(train_texts, train_labels, kept)
    evaluation = _evaluate(eval_bundle, eval_texts, eval_labels, threshold)

    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 4), min_df=2,
                                 max_features=60_000, sublinear_tf=True,
                                 strip_accents="unicode", dtype=np.float32)
    vectorizer.fit(texts)
    wild_adaptation = adapt_tfidf_to_wild_corpus(vectorizer, texts)
    X = vectorizer.transform(texts)
    binarizer = MultiLabelBinarizer(classes=kept)
    y = binarizer.fit_transform(filtered_labels)
    classifier = OneVsRestClassifier(
        SGDClassifier(loss="log_loss", max_iter=1000, tol=1e-3,
                      class_weight=None, random_state=42, average=True)
    )
    classifier.fit(X, y)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    bundle = {"vectorizer": vectorizer, "classifier": classifier,
              "labels": kept, "threshold": threshold, "min_positive_support": MIN_POSITIVES}
    with MODEL_PATH.open("wb") as stream:
        pickle.dump(bundle, stream, protocol=pickle.HIGHEST_PROTOCOL)

    counts = Counter(label for labels in filtered_labels for label in labels)
    metadata = {
        "model_name": "Source-backed Solidity vulnerability category tagger",
        "task": "multi-label category candidate tagging",
        "created_by": "python -m ml.train_category_model",
        "training_rows": len(texts),
        "distinct_source_hashes": len(set(hashes)),
        "known_vulnerability_rows_only": True,
        "secure_rows_used_for_category_training": 0,
        "feature_type": "character 3-4 gram TF-IDF from Solidity source with comments removed",
        "evaluation": evaluation,
        "unlabeled_corpus_adaptation": wild_adaptation,
        "category_score_threshold": threshold,
        "minimum_category_positive_support": MIN_POSITIVES,
        "category_aliases": CATEGORY_ALIASES,
        "categories_trained": {label: counts[label] for label in kept},
        "categories_omitted_below_minimum_support": {label: count for label, count in supports.items()
                                                       if count < MIN_POSITIVES},
        "source_sample_memberships": dict(source_counts),
        "trainable_datasets": sorted(TRAINABLE_DATASETS),
        "not_used_for_supervised_category_training": {
            "SmartBugs Wild": "source contracts have no vulnerability category ground truth",
            "SCONE-bench": "exploit records lack local target source code for source-based features",
        },
        "label_semantics": "Dataset-reported category tags with obvious aliases normalized. One-vs-rest fitting treats an unlisted category as negative; incomplete source annotations can introduce false-negative label noise.",
        "limitations": [
            "Category tags are model candidates, not confirmed findings or exploitability verdicts.",
            "Source taxonomies remain dataset-native except for the explicit aliases listed in metadata.",
            "Categories retained need at least "
            f"{MIN_POSITIVES} source-backed examples; rarer ones are listed in "
            "categories_omitted_below_minimum_support and fall back to the static rule layer.",
            "The shipped model is refit on all labeled rows after the held-out evaluation; "
            "metrics under 'evaluation' come from a 20% held-out split (random_state=42) and "
            "measure generalization, not the shipped fit.",
            "The category model categorizes labeled-positive records; the separate binary model handles the vulnerable/secure decision.",
            "The source annotations vary in completeness; absence of a tag is not a reliable negative label.",
            "Solidity comments are removed to reduce label leakage from explanatory comments and audit annotations.",
        ],
        "model_sha256": hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest(),
    }
    METADATA_PATH.write_text(json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")
    return metadata


if __name__ == "__main__":
    result = train()
    print(json.dumps(result, indent=2, ensure_ascii=False))
