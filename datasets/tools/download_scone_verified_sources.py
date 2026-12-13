"""Fetch Sourcify-verified source for SCONE-bench target addresses.

Original SCONE-bench files are read-only. Results are written as a separate
derived cache with fetch status, match metadata and per-file SHA-256 hashes.
"""

from __future__ import annotations

import concurrent.futures
import csv
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
CSV_PATH = ROOT / "datasets" / "external" / "scone-bench" / "dataset" / "scone_bench.csv"
OUT = ROOT / "datasets" / "derived" / "scone_verified_sources"
CHAINS = {"mainnet": "1", "bsc": "56", "base": "8453", "arbi": "42161"}
USER_AGENT = "SmartContractAnalyzer-Research/1.0"


def _fetch(row: dict[str, str]) -> dict:
    chain = row.get("chain", "").casefold()
    chain_id = CHAINS.get(chain)
    address = row.get("target_contract_address", "").lower()
    result = {
        "dataset": "SCONE-bench", "case_name": row.get("case_name"),
        "task_source": row.get("task_source"), "chain": chain,
        "chain_id": chain_id, "address": address,
        "fork_block_number": row.get("fork_block_number"),
        "label_status": "confirmed_exploit", "source": "Sourcify v2 API",
        "status": "unavailable", "match_id": None, "verified_at": None,
        "creation_match": None, "runtime_match": None, "is_proxy": None,
        "source_files": [], "error": None,
    }
    if not chain_id or not re.fullmatch(r"0x[0-9a-f]{40}", address):
        result["error"] = "unsupported_chain_or_address"
        return result
    url = f"https://sourcify.dev/server/v2/contract/{chain_id}/{address}?fields=all"
    data = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=45) as response:
                data = json.loads(response.read())
            break
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                result["status"] = "not_verified_on_sourcify"
                result["error"] = "HTTP 404"
                return result
            if exc.code not in (429, 500, 502, 503, 504) or attempt == 3:
                result["error"] = f"HTTP {exc.code}"
                return result
            time.sleep(2 ** attempt)
        except Exception as exc:  # record per-case network/parser errors and continue
            if attempt == 3:
                result["error"] = f"{type(exc).__name__}: {exc}"
                return result
            time.sleep(2 ** attempt)
    if not data:
        result["error"] = "empty_response"
        return result

    result.update({
        "status": "verified_source_retrieved",
        "match_id": data.get("matchId"),
        "verified_at": data.get("verifiedAt"),
        "creation_match": data.get("creationMatch"),
        "runtime_match": data.get("runtimeMatch"),
        "is_proxy": (data.get("proxyResolution") or {}).get("isProxy"),
        "compiler": data.get("compilation", {}).get("compiler"),
        "compiler_version": data.get("compilation", {}).get("compilerVersion"),
        "source_files": [],
    })
    source_map = data.get("sources") or {}
    case_dir = OUT / str(chain_id) / address[2:]
    for source_name, info in sorted(source_map.items()):
        if not isinstance(info, dict) or not isinstance(info.get("content"), str):
            continue
        normalized_name = source_name.replace("\\", "/")
        # Sourcify standard-json inputs can qualify paths as project:/foo.sol.
        normalized_name = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*:/+", "", normalized_name)
        relative = PurePosixPath(normalized_name)
        if relative.is_absolute() or ".." in relative.parts:
            continue
        safe_parts = [re.sub(r'[<>:"|?*]', "_", part).rstrip(" .") for part in relative.parts]
        if not safe_parts or any(not part for part in safe_parts):
            continue
        target = case_dir.joinpath(*safe_parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        content = info["content"]
        target.write_text(content, encoding="utf-8", newline="\n")
        result["source_files"].append({
            "path": str(target.relative_to(OUT)).replace("\\", "/"),
            "original_source_path": source_name,
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
            "bytes": len(content.encode("utf-8")),
            "spdx_license": _spdx_license(content),
        })
    if not result["source_files"]:
        result["status"] = "verified_but_no_source_content"
        result["error"] = "Sourcify response contained no retrievable source files"
    else:
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / "_sourcify_case.json").write_text(
            json.dumps(result, ensure_ascii=True, indent=2), encoding="utf-8")
    return result


def _spdx_license(source: str) -> str | None:
    match = re.search(r"SPDX-License-Identifier:\s*([^\s*]+)", source, re.IGNORECASE)
    return match.group(1) if match else None


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with CSV_PATH.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(_fetch, row): row for row in rows}
        for future in concurrent.futures.as_completed(futures):
            row = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:
                results.append({
                    "dataset": "SCONE-bench", "case_name": row.get("case_name"),
                    "chain": row.get("chain"), "address": row.get("target_contract_address"),
                    "label_status": "confirmed_exploit", "status": "source_fetch_error",
                    "error": f"{type(exc).__name__}: {exc}", "source_files": [],
                })
    results.sort(key=lambda item: (item["chain_id"] or "", item["address"]))
    manifest = OUT / "scone_source_manifest.jsonl"
    manifest.write_text("".join(json.dumps(item, ensure_ascii=True) + "\n" for item in results), encoding="utf-8")
    print(json.dumps({
        "source_rows": len(rows),
        "retrieved": sum(row["status"] == "verified_source_retrieved" for row in results),
        "not_verified": sum(row["status"] == "not_verified_on_sourcify" for row in results),
        "other_failures": sum(row["status"] not in {"verified_source_retrieved", "not_verified_on_sourcify"} for row in results),
        "source_files": sum(len(row["source_files"]) for row in results),
        "manifest": str(manifest),
    }, indent=2))


if __name__ == "__main__":
    main()
