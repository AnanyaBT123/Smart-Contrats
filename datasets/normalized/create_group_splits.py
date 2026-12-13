"""Create deterministic group-safe train/test assignments without joining labels."""
import hashlib, json, pathlib
BASE = pathlib.Path(__file__).resolve().parent
files = ["paper1_annotated.jsonl", "dappscan.jsonl", "solidifi_benchmark.jsonl",
         "scone_bench.jsonl", "smartbugs_wild.jsonl", "smartbugs_curated.jsonl",
         "paper1_sample_of_interest.jsonl", "paper1_sample_of_interest_without_arithmetic.jsonl",
         "paper1_annotated_with_code.jsonl", "dappscan_annotations.jsonl",
         "solidifi_injections.jsonl", "scone_bench_cases.jsonl"]
paper1 = {}
for line in (BASE / "paper1_annotated_with_code.jsonl").open(encoding="utf-8"):
    r=json.loads(line); paper1[r["record_id"]]=r.get("duplicate_group") or r.get("git_blob_oid")
out=BASE / "group_splits.jsonl"; seen=set(); rows=[]
for name in files:
    p=BASE/name
    if not p.exists(): continue
    for line in p.open(encoding="utf-8"):
        r=json.loads(line); ds=r.get("dataset_id",name); rid=r.get("record_id")
        group=r.get("split_group") or r.get("duplicate_group") or r.get("git_blob_oid")
        if ds=="paper1-annotated" and name.startswith("paper1_sample"):
            group=paper1.get(str(rid),f"paper1-id:{rid}")
        if ds=="DAppSCAN" and r.get("contract_ref"):
            group=r.get("split_group") or f"dappscan-unlinked:{r['contract_ref']}"
        if ds=="DAppSCAN" and not group:
            group=f"dappscan-bytecode:{rid}"
        if not group: group=f"{ds}:{rid}"
        key=(ds,str(rid),str(group))
        if key in seen: continue
        seen.add(key)
        bucket=int(hashlib.sha256(str(group).encode()).hexdigest()[:8],16)%10
        split="test" if bucket < 2 else "train"
        rows.append({"dataset_id":ds,"record_id":rid,"split_group":group,"split":split})
with out.open("w",encoding="utf-8",newline="\n") as f:
    for r in rows: f.write(json.dumps(r,ensure_ascii=True)+"\n")
print(json.dumps({"assignments":len(rows),"split_groups":len({r['split_group'] for r in rows}),"test":sum(r['split']=='test' for r in rows),"train":sum(r['split']=='train' for r in rows),"output":str(out)}))
