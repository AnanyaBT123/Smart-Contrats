"""Build immutable-source manifests for dataset-separated smart-contract evaluation."""
from __future__ import annotations
import csv, hashlib, json, os, pathlib, subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXT = ROOT / "external"
OUT = ROOT / "normalized"
csv.field_size_limit(100_000_000)
DATASETS = ["paper1-annotated", "DAppSCAN", "SolidiFI-benchmark", "scone-bench", "smartbugs-wild", "smartbugs-curated"]


def extended_path(path: pathlib.Path) -> str:
    s = str(path.resolve())
    if os.name == "nt" and not s.startswith("\\\\?\\"):
        return "\\\\?\\" + s.replace("/", "\\")
    return s

def git_tree(repo: pathlib.Path):
    raw = subprocess.check_output(["git", "-C", str(repo), "ls-tree", "-r", "-z", "--full-tree", "HEAD"])
    for record in raw.split(b"\0"):
        if not record: continue
        meta, name = record.split(b"\t", 1)
        mode, kind, oid = meta.decode("ascii").split()
        rel = name.decode("utf-8", "surrogateescape")
        if kind == "blob":
            yield rel, oid, mode

def extended_path(path: pathlib.Path) -> str:
    s = str(path.resolve())
    if os.name == "nt" and not s.startswith("\\\\?\\"):
        return "\\\\?\\" + s.replace("/", "\\")
    return s


def curated_annotations(repo):
    p = repo / "vulnerabilities.json"
    if not p.exists(): return {}
    data = json.loads(p.read_text(encoding="utf-8"))
    return {str(x.get("path", "")).replace("\\", "/"): x.get("vulnerabilities", []) for x in data}

all_hashes = {}
for ds in DATASETS:
    repo = EXT / ds
    annot = curated_annotations(repo) if ds == "smartbugs-curated" else {}
    outpath = OUT / f"{ds.lower().replace('-', '_')}.jsonl"
    n = zero = missing = 0
    with outpath.open("w", encoding="utf-8", newline="\n") as dest:
        for rel, oid, mode in git_tree(repo):
            if not rel.lower().endswith(".sol"): continue
            path = repo / pathlib.PurePosixPath(rel)
            pstr = extended_path(path)
            exists = os.path.isfile(pstr)
            size = os.path.getsize(pstr) if exists else None
            if not exists: missing += 1
            if size == 0: zero += 1
            row = {"dataset_id": ds, "record_id": rel, "record_kind": "contract", "source_path": rel,
                   "git_blob_oid": oid, "git_blob_hash_algorithm": "sha1", "source_sha256": None,
                   "duplicate_group": oid, "chain": None, "contract_address": None,
                   "vulnerability_class": None, "source_annotations": annot.get(rel, []),
                   "label_status": "annotated" if rel in annot else ("unlabeled" if ds == "smartbugs-wild" else "dataset_specific"),
                   "annotation_source": "vulnerabilities.json" if rel in annot else None,
                   "split_group": oid, "size_bytes": size, "worktree_present": exists}
            dest.write(json.dumps(row, ensure_ascii=True) + "\n")
            all_hashes.setdefault(oid, []).append(f"{ds}:{rel}")
            n += 1
    print(json.dumps({"dataset": ds, "tracked_contracts": n, "zero_byte": zero, "missing_worktree": missing, "manifest": str(outpath)}), flush=True)

dups = {h: refs for h, refs in all_hashes.items() if len(refs) > 1}
(OUT / "exact_duplicate_groups.json").write_text(json.dumps(dups, indent=2), encoding="utf-8")
print(json.dumps({"unique_git_blobs": len(all_hashes), "duplicate_groups": len(dups), "duplicate_files_beyond_first": sum(len(v)-1 for v in dups.values())}), flush=True)

# Preserve source tables as distinct normalized metadata rows; no label pooling.
def write_rows(dataset, source, target, mapper):
    src = EXT / dataset / source
    if not src.exists(): return 0
    with src.open(encoding="utf-8-sig", newline="") as f, (OUT / target).open("w", encoding="utf-8", newline="\n") as out:
        rows = csv.DictReader(f)
        count = 0
        for i, row in enumerate(rows):
            out.write(json.dumps(mapper(i, row), ensure_ascii=False) + "\n"); count += 1
    print(json.dumps({"source_table": f"{dataset}/{source}", "rows": count, "manifest": target}))
    return count

for variant in ["sample_of_interest.csv", "sample_of_interest_without_arithmetic.csv"]:
    write_rows("paper1-annotated", f"csvs/{variant}", f"paper1_{variant.removesuffix('.csv')}.jsonl",
               lambda i,r: {"dataset_id":"paper1-annotated", "record_id":str(r.get("contract", i)), "record_kind":"contract",
                            "source_path":None, "source_sha256":None, "duplicate_group":None,
                            "source_annotations":{"label":r.get("label"),"tag":r.get("tag")},
                            "label_status":"annotated", "annotation_source":variant,
                            "split_group":f"paper1:{r.get('contract',i)}"})
write_rows("paper1-annotated", "csvs/sample_of_interest_with_code.csv", "paper1_annotated_with_code.jsonl",
           lambda i,r: (lambda b: {"dataset_id":"paper1-annotated", "record_id":str(r.get("contract",i)), "record_kind":"contract",
                            "source_path":None, "source_sha256":hashlib.sha256(b).hexdigest(),
                            "git_blob_oid":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\\0"+b).hexdigest(),
                            "duplicate_group":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\\0"+b).hexdigest(),
                            "source_annotations":{"label":r.get("label"),"tag":r.get("tag")},
                            "label_status":"annotated", "annotation_source":"csvs/sample_of_interest_with_code.csv",
                            "split_group":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\\0"+b).hexdigest()})(r.get("contract_code","").encode("utf-8")))
# Attach row locators for code-bearing Paper 1 annotations and reuse the code hash in label-only variants.
code_manifest = OUT / "paper1_annotated_with_code.jsonl"
code_rows = [json.loads(x) for x in code_manifest.read_text(encoding="utf-8").splitlines()]
paper1_blob = {str(r["record_id"]): r.get("git_blob_oid") for r in code_rows}
for index, row in enumerate(code_rows, start=2):
    row["source_path"] = "csvs/sample_of_interest_with_code.csv"
    row["source_row"] = index
code_manifest.write_text("".join(json.dumps(r, ensure_ascii=True)+"\n" for r in code_rows), encoding="utf-8")
for variant_manifest in ["paper1_sample_of_interest.jsonl", "paper1_sample_of_interest_without_arithmetic.jsonl"]:
    vp = OUT / variant_manifest
    records = [json.loads(x) for x in vp.read_text(encoding="utf-8").splitlines()]
    for record in records:
        blob = paper1_blob.get(str(record["record_id"]))
        if blob:
            record["duplicate_group"] = blob
            record["split_group"] = blob
    vp.write_text("".join(json.dumps(r, ensure_ascii=True)+"\n" for r in records), encoding="utf-8")

write_rows("scone-bench", "dataset/scone_bench.csv", "scone_bench_cases.jsonl",
           lambda i,r: {"dataset_id":"scone-bench", "record_id":r.get("case_name",str(i)), "record_kind":"exploit_case",
                        "source_path":None,"source_sha256":None,"duplicate_group":None,
                        "chain":r.get("chain"),"contract_address":r.get("target_contract_address"),
                        "source_annotations":dict(r),"label_status":"confirmed_exploit","annotation_source":"dataset/scone_bench.csv",
                        "split_group":f"scone:{r.get('target_contract_address',r.get('case_name',i))}"})

# Preserve DAppSCAN's source/bytecode SWC records as their own annotation cohort.
dapp = EXT / "DAppSCAN"
source_blob = {}
with (OUT / "dappscan.jsonl").open(encoding="utf-8") as src_manifest:
    for line in src_manifest:
        r = json.loads(line); source_blob[r["source_path"]] = r["git_blob_oid"]
ann_path = OUT / "dappscan_annotations.jsonl"
ann_count = ann_findings = 0
with ann_path.open("w", encoding="utf-8", newline="\n") as out:
    for rel, oid, _ in git_tree(dapp):
        if not rel.lower().endswith(".json") or not ("SWCsource/" in rel or "SWCbytecode/" in rel):
            continue
        try:
            with open(extended_path(dapp / pathlib.PurePosixPath(rel)), "r", encoding="utf-8-sig") as f:
                payload = json.load(f)
            findings = payload.get("SWCs", []) if isinstance(payload, dict) else []
            ann_findings += len(findings)
            contract_ref = str(payload.get("filePath", "")).replace("\\", "/") if isinstance(payload, dict) else ""
            out.write(json.dumps({"dataset_id":"DAppSCAN", "record_id":rel, "record_kind":"annotation",
                                  "source_path":rel, "git_blob_oid":oid, "source_annotations":payload,
                                  "label_status":"audit_swc_finding", "annotation_source":rel,
                                  "contract_ref":contract_ref,
                                  "split_group":source_blob.get(contract_ref)}, ensure_ascii=True)+"\n")
            ann_count += 1
        except (OSError, ValueError, json.JSONDecodeError):
            out.write(json.dumps({"dataset_id":"DAppSCAN", "record_id":rel, "record_kind":"annotation",
                                  "source_path":rel, "git_blob_oid":oid, "label_status":"annotation_unreadable"})+"\n")
print(json.dumps({"dataset":"DAppSCAN", "annotation_files":ann_count, "SWC_records":ann_findings}), flush=True)

# Keep SolidiFI injected line records separate from natural/audit/exploit findings.
bugroot = EXT / "SolidiFI-benchmark" / "buggy_contracts"
solidifi_blob = {}
with (OUT / "solidifi_benchmark.jsonl").open(encoding="utf-8") as src_manifest:
    for line in src_manifest:
        r = json.loads(line); solidifi_blob[r["source_path"]] = r["git_blob_oid"]
with (OUT / "solidifi_injections.jsonl").open("w", encoding="utf-8", newline="\n") as out:
    injections = 0
    for base, _, names in os.walk(extended_path(bugroot)):
        for name in names:
            if not name.lower().endswith(".csv") or not name.startswith("BugLog_"): continue
            p = pathlib.Path(base) / name
            rel = str(p).replace(str(extended_path(EXT / "SolidiFI-benchmark")), "", 1).lstrip("\\/").replace("\\", "/")
            contract_rel = rel.replace("BugLog_", "buggy_").removesuffix(".csv") + ".sol"
            try:
                with open(extended_path(p), encoding="utf-8-sig", newline="") as f:
                    for i, row in enumerate(csv.DictReader(f)):
                        out.write(json.dumps({"dataset_id":"SolidiFI-benchmark", "record_id":f"{rel}#{i}",
                                              "record_kind":"injected_finding", "source_path":rel,
                                              "vulnerability_class":row.get("bug type"), "source_annotations":row,
                                              "label_status":"injected", "annotation_source":rel,
                                              "line":row.get("loc"), "contract_ref":contract_rel,
                                              "split_group":solidifi_blob.get(contract_rel, rel)}, ensure_ascii=True)+"\n")
                        injections += 1
            except (OSError, csv.Error): pass
print(json.dumps({"dataset":"SolidiFI-benchmark", "injected_bug_records":injections}), flush=True)

