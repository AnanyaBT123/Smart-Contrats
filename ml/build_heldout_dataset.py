"""Build the held-out evaluation dataset from contracts excluded from training.

The 90-contract synthetic suite and the repository's root contracts carry
explicit labels and are never merged into the research corpus. This module
turns them into one labelled feature matrix plus a manifest that proves no
row shares a content hash with the training or test splits.
"""

from __future__ import annotations

import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from feature_extraction.extractor import MODEL_FEATURE_KEYS, extract_features_from_source

ROOT = Path(__file__).resolve().parents[1]
SUITE = ROOT / "tests" / "solidity_vulnerability_suite"
OUT = ROOT / "datasets" / "testing"

# Root contracts are labelled by directory convention; category follows the
# vulnerability each one demonstrates.
ROOT_CONTRACTS = {
    "contracts/vulnerable/SimpleStorage.sol": "access_control",
    "contracts/vulnerable/TimestampDependency.sol": "time_manipulation",
    "contracts/vulnerable/VulnerableVault.sol": "reentrancy",
    "contracts/secure/SecureVault.sol": "reentrancy",
    "contracts/secure/SecureVaultGuard.sol": "reentrancy",
}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _corpus_hashes() -> set[str]:
    hashes: set[str] = set()
    for name in ("labeled_features.csv", "train_features.csv", "test_features.csv"):
        path = ROOT / "datasets" / "consolidated" / name
        if not path.is_file():
            continue
        with path.open(newline="", encoding="utf-8") as stream:
            for row in csv.DictReader(stream):
                if row.get("content_sha256"):
                    hashes.add(row["content_sha256"])
    return hashes


def _rows() -> list[dict]:
    rows = []
    ground_truth = json.loads((SUITE / "manifests" / "ground_truth.json").read_text(encoding="utf-8"))
    for case in ground_truth["cases"]:
        for variant, label in (("vulnerable", 1), ("secure", 0)):
            rel = SUITE / case["source_paths"][variant]
            rows.append({
                "source_path": str(rel.relative_to(ROOT)),
                "origin": "synthetic_suite",
                "label": label,
                "vulnerability_category": case["vulnerability_category"],
                "vulnerability_subtype": case["vulnerability_subtype"],
                "paired_case": case["case_id"] if "case_id" in case else case["source_paths"]["vulnerable"],
            })
    for rel, category in ROOT_CONTRACTS.items():
        rows.append({
            "source_path": rel,
            "origin": "repository_contracts",
            "label": 0 if "/secure/" in rel else 1,
            "vulnerability_category": category,
            "vulnerability_subtype": Path(rel).stem,
            "paired_case": "repository",
        })
    return rows


def build() -> dict:
    corpus_hashes = _corpus_hashes()
    records, dropped = [], []
    for row in _rows():
        path = ROOT / row["source_path"]
        code = path.read_text(encoding="utf-8", errors="replace")
        digest = _sha256(code)
        if digest in corpus_hashes:
            dropped.append({"source_path": row["source_path"], "content_sha256": digest,
                            "reason": "content hash present in the training corpus"})
            continue
        features = extract_features_from_source(code)
        records.append({
            **{key: features.get(key, 0) for key in MODEL_FEATURE_KEYS},
            "source_path": row["source_path"],
            "origin": row["origin"],
            "label": row["label"],
            "vulnerability_category": row["vulnerability_category"],
            "vulnerability_subtype": row["vulnerability_subtype"],
            "paired_case": row["paired_case"],
            "content_sha256": digest,
        })

    OUT.mkdir(parents=True, exist_ok=True)
    csv_path = OUT / "heldout_contracts.csv"
    columns = list(MODEL_FEATURE_KEYS) + [
        "source_path", "origin", "label", "vulnerability_category",
        "vulnerability_subtype", "paired_case", "content_sha256",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        writer.writerows(records)

    hashes = [record["content_sha256"] for record in records]
    categories = sorted({record["vulnerability_category"] for record in records})
    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "purpose": "held-out evaluation only; never merged into training",
        "rows": len(records),
        "label_counts": {str(label): sum(r["label"] == label for r in records) for label in (0, 1)},
        "categories": categories,
        "origins": sorted({record["origin"] for record in records}),
        "corpus_rows_compared": len(corpus_hashes),
        "corpus_hash_overlap": len(set(hashes) & corpus_hashes),
        "duplicate_rows_within_heldout": len(hashes) - len(set(hashes)),
        "dropped_for_corpus_overlap": dropped,
        "output": "heldout_contracts.csv",
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


if __name__ == "__main__":
    print(json.dumps(build(), indent=2))
