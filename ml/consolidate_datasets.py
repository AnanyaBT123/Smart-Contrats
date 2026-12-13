"""Build a provenance-preserving consolidated corpus from the six audited datasets.

Original dataset repositories are read-only. The output is a derived corpus with
source-specific ground-truth semantics retained on each record. Only source
contracts with explicit binary labels are eligible for supervised training.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
from collections import defaultdict
from pathlib import Path, PurePosixPath
from typing import Any

from feature_extraction.extractor import extract_features_from_source

ROOT = Path(__file__).resolve().parent.parent
EXT = ROOT / "datasets" / "external"
NORMALIZED = ROOT / "datasets" / "normalized"
OUT = ROOT / "datasets" / "consolidated"
SCONE_SOURCE_CACHE = ROOT / "datasets" / "derived" / "scone_verified_sources"
SCONE_SOURCE_MANIFEST = SCONE_SOURCE_CACHE / "scone_source_manifest.jsonl"
FEATURE_KEYS = (
    "state_update_after_external_call", "reentrancy_guard_present",
    "external_call_present", "uses_transfer_or_send",
    "has_withdraw_function", "has_modifier", "function_count", "loc",
)
csv.field_size_limit(100_000_000)

MANIFESTS = {
    "paper1-annotated": "paper1_annotated_with_code.jsonl",
    "DAppSCAN": "dappscan.jsonl",
    "DAppSCAN-annotations": "dappscan_annotations.jsonl",
    "SolidiFI-benchmark": "solidifi_benchmark.jsonl",
    "SolidiFI-injections": "solidifi_injections.jsonl",
    "scone-bench": "scone_bench.jsonl",
    "scone-bench-cases": "scone_bench_cases.jsonl",
    "smartbugs-wild": "smartbugs_wild.jsonl",
    "smartbugs-curated": "smartbugs_curated.jsonl",
}

COMMITS = {
    "paper1-annotated": "da079440bf2cf4fd803c864ef29aeea8a3da50c3",
    "DAppSCAN": "66a56619c44770e05c2db600fa6468115ff0dcd5",
    "SolidiFI-benchmark": "4b0573e1b3f7031396de6f48f7f3e7380222ad3a",
    "scone-bench": "e23cab911996d75fa605633b0bf8891b6a5c4222",
    "smartbugs-wild": "91ec17573d3e0f42cc7d4a6d2883b941901c26e5",
    "smartbugs-curated": "230e649123477eff332742a59a1c7cc6dc286cab",
}


def _lines(path: Path):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def _read_source(dataset: str, relpath: str) -> str | None:
    if not relpath:
        return None
    path = EXT / dataset / PurePosixPath(relpath)
    resolved = str(path.resolve())
    if os.name == "nt" and not resolved.startswith("\\\\?\\"):
        resolved = "\\\\?\\" + resolved.replace("/", "\\")
    try:
        with open(resolved, "r", encoding="utf-8", errors="replace") as stream:
            return stream.read()
    except OSError:
        return None


def _scone_source_cache() -> dict[str, dict[str, Any]]:
    """Load separately downloaded, verified SCONE target source records."""
    if not SCONE_SOURCE_MANIFEST.is_file():
        return {}
    result = {}
    for row in _lines(SCONE_SOURCE_MANIFEST):
        if row.get("status") != "verified_source_retrieved":
            continue
        code_parts = []
        source_paths = []
        for item in row.get("source_files", []):
            original = str(item.get("original_source_path", ""))
            rel = str(item.get("path", ""))
            if not rel.lower().endswith(".sol"):
                continue
            path = SCONE_SOURCE_CACHE / PurePosixPath(rel)
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            code_parts.append(f"\n// Source unit: {original}\n{content}")
            source_paths.append(rel)
        if code_parts:
            result[str(row.get("case_name"))] = {
                "source_code": "\n".join(code_parts),
                "source_paths": source_paths,
                "provenance": row,
            }
    return result


def _category_tokens(value: Any) -> set[str]:
    if value is None:
        return set()
    return {token.strip().lower().replace("-", "_") for token in
            re.findall(r"\d+\s*:\s*([A-Za-z][A-Za-z0-9_-]*)", str(value))}


def _paper1_label(annotations: dict[str, Any]) -> tuple[int | None, str, set[str], str | None]:
    source = str(annotations.get("label", "")).strip().casefold()
    tag = str(annotations.get("tag", "")).strip()
    categories = _category_tokens(tag)
    has_no_tag = tag.strip().casefold().rstrip(";") == "no"
    if source == "smartbugs_results":
        if categories:
            return 1, "paper1_manual_vulnerability_annotation", categories, None
        if has_no_tag:
            return 0, "paper1_manual_no_vulnerability_annotation", set(), None
    elif source == "zeus_vulnerable":
        return 1, "paper1_zeus_vulnerable_cohort", categories, None
    elif source == "smartbugs_curated":
        return 1, "paper1_smartbugs_curated_cohort", categories, None
    elif source == "zeus_safe":
        if categories:
            return None, "paper1_label_annotation_conflict", categories, "zeus_safe cohort conflicts with vulnerability line annotations"
        return 0, "paper1_zeus_safe_cohort", set(), None
    return None, "paper1_unresolved", categories, "no supported binary interpretation for Paper 1 row"


def _add_candidate(candidates: dict, *, dataset: str, record_id: str,
                   source_path: str | None, source_code: str | None,
                   label: int | None, semantics: str, categories: set[str],
                   annotations: Any, split_group: str | None):
    if source_code is None:
        return None
    raw = source_code.encode("utf-8", errors="replace")
    digest = hashlib.sha256(raw).hexdigest()
    group = digest
    item = candidates.setdefault(digest, {
        "content_sha256": digest, "split_group": group, "labels": set(),
        "datasets": set(), "source_records": [], "label_semantics": set(),
        "vulnerability_categories": set(), "annotations": [],
        "source_path": source_path, "source_code": source_code,
        "features": extract_features_from_source(source_code),
    })
    item["datasets"].add(dataset)
    item["source_records"].append({"dataset_id": dataset, "record_id": record_id,
                                   "source_path": source_path, "original_split_group": split_group})
    item["label_semantics"].add(semantics)
    item["vulnerability_categories"].update(categories)
    if annotations is not None:
        item["annotations"].append({"dataset_id": dataset, "record_id": record_id,
                                    "source_annotations": annotations})
    if label in (0, 1):
        item["labels"].add(label)
    return digest


def _normalized_code_key(source: str) -> str:
    """Formatting/comment-insensitive lexical key for split grouping."""
    source = re.sub(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/',
        lambda match: " " if match.group().startswith(("//", "/*")) else match.group(),
        source,
    )
    tokens = re.findall(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|0x[0-9a-fA-F]+|\d+|'
        r'[A-Za-z_$][\w$]*|==|!=|<=|>=|=>|\+\+|--|&&|\|\||[^\s]', source)
    return hashlib.sha256(" ".join(tokens).encode("utf-8")).hexdigest()


def _group_source_families(candidates: dict[str, dict[str, Any]]) -> dict[str, str]:
    """Keep normalized source copies and DAppSCAN project folders in one split."""
    parent = {digest: digest for digest in candidates}

    def find(value: str) -> str:
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value

    def union(left: str, right: str) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[max(a, b)] = min(a, b)

    family_members: dict[str, list[str]] = defaultdict(list)
    for digest, item in candidates.items():
        family_members[_normalized_code_key(item["source_code"])].append(digest)
        for record in item["source_records"]:
            if record.get("dataset_id") != "DAppSCAN":
                continue
            parts = PurePosixPath(str(record.get("source_path") or "").replace("\\", "/")).parts
            try:
                index = parts.index("contracts")
            except ValueError:
                continue
            if index + 1 < len(parts):
                family_members["dappscan-project:" + "/".join(parts[:index + 2])].append(digest)
    for members in family_members.values():
        if len(members) > 1:
            first = members[0]
            for other in members[1:]:
                union(first, other)
    components: dict[str, list[str]] = defaultdict(list)
    for digest in candidates:
        components[find(digest)].append(digest)
    result = {}
    for members in components.values():
        group_id = hashlib.sha256("\n".join(sorted(members)).encode("ascii")).hexdigest()
        for digest in members:
            result[digest] = group_id
    return result


def build() -> dict[str, Any]:
    OUT.mkdir(parents=True, exist_ok=True)
    candidates: dict[str, dict[str, Any]] = {}
    label_by_record: dict[tuple[str, str], dict[str, Any]] = {}
    linked_annotations: dict[str, list[dict[str, Any]]] = defaultdict(list)
    injection_records: dict[str, list[dict[str, Any]]] = defaultdict(list)
    scone_sources = _scone_source_cache()
    scone_case_count = sum(1 for row in _lines(NORMALIZED / MANIFESTS["scone-bench-cases"])
                           if row.get("record_kind") == "exploit_case")

    # Preserve DAppSCAN findings separately and join only annotations with an
    # explicit source-contract reference.
    for row in _lines(NORMALIZED / MANIFESTS["DAppSCAN-annotations"]):
        payload = row.get("source_annotations") or {}
        contract_ref = row.get("contract_ref")
        swcs = payload.get("SWCs", []) if isinstance(payload, dict) else []
        if contract_ref and swcs:
            linked_annotations[contract_ref].extend(swcs)

    # SolidiFI's unit of truth is the injected line. Group these by buggy source
    # contract; they remain labeled as injected, not natural exploit findings.
    for row in _lines(NORMALIZED / MANIFESTS["SolidiFI-injections"]):
        ref = row.get("contract_ref")
        if ref:
            injection_records[ref].append(row)

    # Paper 1 provides source code embedded in its CSV and both vulnerable and
    # explicitly safe cohorts. Tags and original cohort labels are retained.
    paper_manifest = list(_lines(NORMALIZED / MANIFESTS["paper1-annotated"]))
    csv_path = EXT / "paper1-annotated" / "csvs" / "sample_of_interest_with_code.csv"
    with csv_path.open(encoding="utf-8-sig", newline="") as stream:
        for source_row, row in enumerate(csv.DictReader(stream), start=2):
            ann = {"label": row.get("label"), "tag": row.get("tag")}
            label, semantics, categories, exclusion = _paper1_label(ann)
            source_code = row.get("contract_code") or ""
            record_id = str(row.get("contract") or f"csv-row-{source_row}")
            manifest_row = next((r for r in paper_manifest if r.get("record_id") == record_id), {})
            digest = _add_candidate(candidates, dataset="paper1-annotated", record_id=record_id,
                                    source_path=f"csvs/sample_of_interest_with_code.csv#row={source_row}",
                                    source_code=source_code, label=label, semantics=semantics,
                                    categories=categories, annotations=ann,
                                    split_group=manifest_row.get("split_group"))
            label_by_record[("paper1-annotated", record_id)] = {
                "label": label, "label_semantics": semantics, "categories": sorted(categories),
                "candidate_sha256": digest, "exclusion_reason": exclusion,
            }

    # Curated benchmark vulnerability and vulnerable-line annotations.
    for row in _lines(NORMALIZED / MANIFESTS["smartbugs-curated"]):
        if row.get("record_kind") != "contract":
            continue
        source_code = _read_source("smartbugs-curated", row.get("source_path"))
        annotations = row.get("source_annotations") or []
        categories = {str(a.get("category", "")).strip().casefold()
                      for a in annotations if isinstance(a, dict) and a.get("category")}
        label = 1 if categories else None
        digest = _add_candidate(candidates, dataset="smartbugs-curated", record_id=row["record_id"],
                                source_path=row.get("source_path"), source_code=source_code,
                                label=label, semantics="smartbugs_curated_vulnerable_annotation" if label else "curated_label_missing",
                                categories=categories, annotations=annotations,
                                split_group=row.get("split_group"))
        label_by_record[("smartbugs-curated", row["record_id"])] = {
            "label": label, "label_semantics": "smartbugs_curated_vulnerable_annotation" if label else "unresolved",
            "categories": sorted(categories), "candidate_sha256": digest,
            "exclusion_reason": None if label else "curated vulnerability annotation missing",
        }

    # SolidiFI contracts are positive only when injection logs reference them.
    for row in _lines(NORMALIZED / MANIFESTS["SolidiFI-benchmark"]):
        if row.get("record_kind") != "contract":
            continue
        rel = row.get("source_path")
        # The repository also tracks one copy per scanner result. Those are
        # tool outputs, not independent injected examples; only the canonical
        # buggy_contracts sources are joinable to BugLog injection records.
        if not str(rel).startswith("buggy_contracts/"):
            continue
        injections = injection_records.get(rel, [])
        source_code = _read_source("SolidiFI-benchmark", rel)
        categories = {str(i.get("vulnerability_class", "")).strip().casefold().replace("-", "_")
                      for i in injections if i.get("vulnerability_class")}
        label = 1 if injections else None
        semantics = "solidifi_injected_bug" if injections else "solidifi_label_missing"
        digest = _add_candidate(candidates, dataset="SolidiFI-benchmark", record_id=row["record_id"],
                                source_path=rel, source_code=source_code, label=label,
                                semantics=semantics, categories=categories,
                                annotations=injections, split_group=row.get("split_group"))
        label_by_record[("SolidiFI-benchmark", row["record_id"])] = {
            "label": label, "label_semantics": semantics, "categories": sorted(categories),
            "candidate_sha256": digest,
            "exclusion_reason": None if injections else "no injection record linked to this source",
        }

    # DAppSCAN supplies positive audit/SWC findings, not secure negatives.
    for row in _lines(NORMALIZED / MANIFESTS["DAppSCAN"]):
        if row.get("record_kind") != "contract":
            continue
        rel = row.get("source_path")
        findings = linked_annotations.get(rel, [])
        # Unannotated DAppSCAN contracts remain in the registry. Avoid reading
        # and featurizing the full 21k-source cohort when no label can use it.
        source_code = _read_source("DAppSCAN", rel) if findings else None
        categories = {str(f.get("category", "")).strip().casefold().replace("-", "_")
                      for f in findings if isinstance(f, dict) and f.get("category")}
        label = 1 if findings and source_code else None
        semantics = "dappscan_audit_swc_finding" if label is not None else "dappscan_unlabeled_contract"
        digest = _add_candidate(candidates, dataset="DAppSCAN", record_id=row["record_id"],
                                source_path=rel, source_code=source_code,
                                label=label, semantics=semantics,
                                categories=categories, annotations=findings,
                                split_group=row.get("split_group"))
        label_by_record[("DAppSCAN", row["record_id"])] = {
            "label": label, "label_semantics": semantics, "categories": sorted(categories),
            "candidate_sha256": digest,
            "exclusion_reason": None if label is not None else "audit annotation absent or source could not be read",
        }

    # SCONE cases are confirmed real-world exploit incidents. When verified
    # target source can be recovered, use it as a binary-positive training
    # record. SCONE does not provide a category label, so keep categories empty.
    for row in _lines(NORMALIZED / MANIFESTS["scone-bench-cases"]):
        if row.get("record_kind") != "exploit_case":
            continue
        case_name = str(row.get("record_id", ""))
        recovered = scone_sources.get(case_name)
        if not recovered:
            label_by_record[("scone-bench", case_name)] = {
                "label": 1, "label_semantics": "scone_confirmed_exploit_case",
                "categories": [], "candidate_sha256": None,
                "exclusion_reason": "confirmed exploit metadata has no locally recovered verified Solidity source",
            }
            continue
        provenance = recovered["provenance"]
        digest = _add_candidate(
            candidates, dataset="scone-bench", record_id=case_name,
            source_path=";".join(recovered["source_paths"]),
            source_code=recovered["source_code"], label=1,
            semantics="scone_confirmed_exploit_case", categories=set(),
            annotations={
                "case_metadata": row.get("source_annotations", {}),
                "source_retrieval": {
                    "provider": provenance.get("source"),
                    "chain_id": provenance.get("chain_id"),
                    "address": provenance.get("address"),
                    "verified_at": provenance.get("verified_at"),
                    "creation_match": provenance.get("creation_match"),
                    "runtime_match": provenance.get("runtime_match"),
                    "is_proxy": provenance.get("is_proxy"),
                },
            },
            split_group=row.get("split_group"),
        )
        label_by_record[("scone-bench", case_name)] = {
            "label": 1, "label_semantics": "scone_confirmed_exploit_case",
            "categories": [], "candidate_sha256": digest,
            "exclusion_reason": None,
        }

    # Resolve duplicate source files across datasets. Conflicting binary labels
    # are retained in the registry but excluded from the supervised matrix.
    split_groups = _group_source_families(candidates)
    model_rows = []
    conflict_count = 0
    for item in candidates.values():
        labels = item.pop("labels")
        conflict = len(labels) > 1
        if conflict:
            conflict_count += 1
        label = next(iter(labels)) if len(labels) == 1 else None
        source_rows = item.pop("source_records")
        row = {
            "content_sha256": item["content_sha256"], "split_group": split_groups[item["content_sha256"]],
            "split": "test" if int(hashlib.sha256(item["split_group"].encode()).hexdigest()[:8], 16) % 10 < 2 else "train",
            "label": label,
            "label_semantics": sorted(item.pop("label_semantics")),
            "vulnerability_categories": sorted(item.pop("vulnerability_categories")),
            "source_datasets": sorted(item.pop("datasets")),
            "source_records": source_rows,
            "annotations": item.pop("annotations"),
            "features": item.pop("features"),
            "model_eligible": label in (0, 1) and not conflict,
            "exclusion_reason": "conflicting labels on byte-identical source" if conflict else (
                None if label in (0, 1) else "no compatible explicit binary label"),
        }
        model_rows.append(row)

    # Consolidated registry includes every normalized record from all six
    # sources, including unlabeled Wild contracts and SCONE exploit cases.
    registry_path = OUT / "consolidated_registry.jsonl"
    registry_count = 0
    registry_by_dataset: dict[str, int] = defaultdict(int)
    with registry_path.open("w", encoding="utf-8", newline="\n") as out:
        for manifest_key, manifest_file in MANIFESTS.items():
            for source_row in _lines(NORMALIZED / manifest_file):
                row = dict(source_row)
                dataset = str(row.get("dataset_id", manifest_key))
                record_id = str(row.get("record_id", ""))
                assignment = label_by_record.get((dataset, record_id))
                if assignment:
                    row["consolidated_label"] = assignment["label"]
                    row["consolidated_label_semantics"] = assignment["label_semantics"]
                    row["consolidated_categories"] = assignment["categories"]
                    row["model_candidate_sha256"] = assignment["candidate_sha256"]
                    row["model_exclusion_reason"] = assignment["exclusion_reason"]
                elif dataset == "scone-bench" and row.get("record_kind") == "exploit_case":
                    row["consolidated_label"] = 1
                    row["consolidated_label_semantics"] = "confirmed_exploit_case_without_contract_source"
                    row["consolidated_categories"] = []
                    row["model_candidate_sha256"] = None
                    row["model_exclusion_reason"] = "SCONE case metadata has no target Solidity source in the local corpus"
                elif row.get("label_status") == "injected":
                    row["consolidated_label"] = 1
                    row["consolidated_label_semantics"] = "injected_bug_annotation"
                    row["model_candidate_sha256"] = None
                    row["model_exclusion_reason"] = "annotation row; contract-level feature row is stored separately"
                else:
                    row["consolidated_label"] = None
                    row["consolidated_label_semantics"] = "unlabeled_or_dataset_specific"
                    row["model_candidate_sha256"] = None
                    row["model_exclusion_reason"] = "no compatible source-backed binary label"
                out.write(json.dumps(row, ensure_ascii=True, default=str) + "\n")
                registry_count += 1
                registry_by_dataset[dataset] += 1

    feature_path = OUT / "labeled_contract_features.jsonl"
    with feature_path.open("w", encoding="utf-8", newline="\n") as out:
        for row in sorted(model_rows, key=lambda x: x["content_sha256"]):
            out.write(json.dumps(row, ensure_ascii=True, default=str) + "\n")

    import pandas as pd
    eligible = [row for row in model_rows if row["model_eligible"]]
    columns = {key: [row["features"].get(key, 0) for row in eligible] for key in FEATURE_KEYS}
    columns.update({
        "label": [row["label"] for row in eligible],
        "vulnerability_type": [";".join(row["vulnerability_categories"]) or "unmapped" for row in eligible],
        "content_sha256": [row["content_sha256"] for row in eligible],
        "split_group": [row["split_group"] for row in eligible],
        "split": [row["split"] for row in eligible],
        "source_datasets": [";".join(row["source_datasets"]) for row in eligible],
    })
    feature_df = pd.DataFrame(columns)
    feature_df.to_csv(OUT / "labeled_features.csv", index=False)
    feature_df[feature_df["split"] == "train"].to_csv(OUT / "train_features.csv", index=False)
    feature_df[feature_df["split"] == "test"].to_csv(OUT / "test_features.csv", index=False)

    summary = {
        "dataset_commits": COMMITS,
        "registry_records": registry_count,
        "registry_records_by_dataset": dict(sorted(registry_by_dataset.items())),
        "unique_source_contracts_with_code": len(model_rows),
        "supervised_eligible_unique_contracts": len(eligible),
        "conflicting_duplicate_sources_excluded": conflict_count,
        "split_strategy": "deterministic 80/20 hash split by connected component of normalized-source duplicates and DAppSCAN project folder; exact source duplicates are merged first",
        "split_group_components": len(set(split_groups.values())),
        "train_records": int((feature_df["split"] == "train").sum()),
        "test_records": int((feature_df["split"] == "test").sum()),
        "train_label_counts": {str(k): int(v) for k, v in feature_df[feature_df["split"] == "train"]["label"].value_counts().items()},
        "test_label_counts": {str(k): int(v) for k, v in feature_df[feature_df["split"] == "test"]["label"].value_counts().items()},
        "datasets_with_source_labeled_features": sorted({d for row in eligible for d in row["source_datasets"]}),
        "eligible_contracts_by_dataset": {dataset: sum(dataset in row["source_datasets"] for row in eligible)
                                           for dataset in sorted({d for row in eligible for d in row["source_datasets"]})},
        "wild_records_preserved_unlabeled": True,
        "scone_confirmed_exploit_cases_total": scone_case_count,
        "scone_verified_source_cases_in_model_matrix": sum(
            "scone-bench" in row["source_datasets"] and row["model_eligible"] for row in model_rows),
        "scone_cases_with_recovered_source": len(scone_sources),
        "scone_cases_without_recovered_source": max(0, scone_case_count - len(scone_sources)),
        "scone_categories": "not provided by SCONE; exploit-confirmed binary positives only",
        "target_definition": "A source-backed contract has a vulnerability-related condition according to its source dataset's explicit label, audit SWC finding, curated annotation, or bug-injection annotation. Original label semantics are preserved separately.",
        "outputs": ["consolidated_registry.jsonl", "labeled_contract_features.jsonl", "labeled_features.csv", "train_features.csv", "test_features.csv"],
    }
    (OUT / "consolidation_manifest.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    print(json.dumps(build(), indent=2))
