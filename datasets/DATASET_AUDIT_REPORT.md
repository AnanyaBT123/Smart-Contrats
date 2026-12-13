# Dataset Audit Report

Audit date: 2026-11-23 (Asia/Kolkata)

This audit covers the downloaded repositories in `datasets/external/`. Sources were treated as immutable. Normalized evaluation metadata belongs under `datasets/normalized/`; labels are not merged across datasets. The common schema and split policy are in `datasets/normalized/schema.json`.

## Summary

| Dataset | Source commit | Expected / reference count | Observed (contracts; all files) | Status |
|---|---|---:|---:|---|
| Paper 1 annotated | [fsalzano/Empirical-Analysis-of-Vulnerability-Detection-Tools-for-Solidity-Smart-Contracts](https://github.com/fsalzano/Empirical-Analysis-of-Vulnerability-Detection-Tools-for-Solidity-Smart-Contracts) | 2,182 annotated instances | 2,182 rows; 2,167 unique IDs; 2,181 `.sol`; 4,342 files | Download/integrity verified; rows are instances, not a one-to-one file count |
| DAppSCAN | [InPlusLab/DAppSCAN](https://github.com/InPlusLab/DAppSCAN) | README: 21,457 Solidity files; 608 audits; 682 DApps | 21,458 tracked `.sol`; 31,443 tracked files; 2 zero-byte; 2,534 SWC records | Present; every tracked `.sol` path resolves with extended paths; count differs from README by +1 |
| SolidiFI benchmark | [DependableSystemsLab/SolidiFI-benchmark](https://github.com/DependableSystemsLab/SolidiFI-benchmark) | 9,369 injected bug records | 1,700 `.sol`; 1,700 paired CSVs; 5,107 files; 9,369 BugLog rows | Counts match; injection labels/lines normalized separately |
| SCONE-bench | [anthropics/scone-bench](https://github.com/anthropics/scone-bench) | 405 in Dec 2025 paper snapshot; current repo documents 417 | 417 benchmark cases; 53 files; 12 post-cutoff rows (subset) | Current data count matches README; post-cutoff rows are included in main CSV |
| SmartBugs Wild | [smartbugs/smartbugs-wild](https://github.com/smartbugs/smartbugs-wild) | 47,398 contracts | 47,398 `.sol`; 47,407 files | Count matches README; labels are not supplied as ground truth |
| SmartBugs Curated | [smartbugs/smartbugs-curated](https://github.com/smartbugs/smartbugs-curated) | 143 contracts | 143 `.sol`; 143 annotation records; 158 files | Count and annotations match: 207 vulnerability entries with 222 line references |

## Integrity, duplicates, and missing files

All six repositories have a Git working tree with zero reported modifications. Git tree entries were compared with the worktree using Windows extended paths; `datasets/normalized/worktree_integrity.json` records every tracked file and found zero missing files in all six repositories. DAppSCAN initially failed checkout on Windows long paths; checkout was repaired through a short drive mapping. Ordinary Win32 traversal can still undercount paths beyond the legacy path limit, so use Git plumbing or extended paths for DAppSCAN downstream reads.

DAppSCAN has two zero-byte Solidity files (`Trail_of_Bits-FraxFinance/.../test.sol` and `Inspex-SimpliChef.../Cake.sol`). They are retained and flagged as zero-byte source artifacts; no evidence establishes whether they are intentional. Paper 1 has three zero-byte files: a `.gitkeep` and two `.hex` artifacts. SolidiFI-benchmark has one zero-byte artifact under `results/Smartcheck/.../re`; these are not counted as corrupt without source-level evidence. No broad Solidity compilation was run because the repositories contain heterogeneous compiler versions and dependencies.

Exact-content grouping uses each repository's Git blob object ID (the same object hash is content-derived) and is recorded in the normalized manifests. Across 65,616 distinct Solidity Git blob IDs there are 3,084 repeated groups and 7,267 additional copies; 272 groups cross dataset boundaries. Per-dataset duplicate groups: Paper 1 = 3, DAppSCAN = 2,462, SolidiFI = 348, SmartBugs Wild = 0, Curated = 0. Repeated contract identifiers in Paper 1 are preserved as separate annotated instances but share their ID group. SHA-256 checksums for principal data/annotation/metadata files are in `datasets/normalized/SHA256SUMS.metadata.txt`; per-file SHA-256 was not calculated for the multi-gigabyte corpora because Git blob IDs provide exact duplicate grouping and repo object integrity was checked.

Git LFS: `git lfs ls-files` returned zero LFS-managed files for all six repositories. `git fsck --full --no-reflogs` succeeded for all six. All tracked Solidity paths were present when checked using extended Windows paths; normalized manifests report zero missing tracked contract files. Git status is clean. DAppSCAN submodule `DAppSCAN-bytecode/solc-DApp` is initialized at `664cab2d19b267416171a743f49a82275987741d`; its separate worktree is clean, `git fsck` passes, and it has 33 tracked files. The `.gitmodules` entry for CFGBuilder is not a gitlink in this commit and has no dataset files to initialize.

## Count discrepancy investigations

**SmartBugs Curated:** The downloaded README and `vulnerabilities.json` both contain 143 records, matching 143 `.sol` files. Some older summaries use 142; the checked-out repository is internally consistent at 143, but the one-record difference across historical references cannot be resolved from this shallow source snapshot, so both counts are documented rather than silently reconciled.

**SCONE-bench:** Repository README explicitly states 417 main tasks, says the Dec 2025 evaluation used a 405-task snapshot, and identifies 12 newer post-cutoff cases. The observed main CSV has 417 rows and the post-cutoff CSV has 12 rows. The latter are a subset, not additional rows to add to the 417 total. All 417 case names are unique; 408 chain/address pairs occur, so address-based grouping is needed for split isolation.

**DAppSCAN:** The checked-in README reports 21,457 Solidity files; the current Git tree contains 21,458 tracked `.sol` paths. All 31,443 tracked files exist in the repaired worktree, so this is a +1 README-versus-snapshot count discrepancy, not a missing checkout file.

## Labels, licenses, and limitations

- **Paper 1:** CSV annotation records include `label`, `tag`, and contract identity; with-code CSV variants preserve embedded code. Repository has no top-level license file. Respect upstream contract licenses and seek permission for redistribution if needed.
- **DAppSCAN:** Source and bytecode SWC/audit artifacts are distinct annotation types. README gives dataset statistics but no top-level license was found. Individual projects retain their own licensing terms.
- **SolidiFI:** The benchmark is bug-injected, not naturally occurring confirmed vulnerabilities. `LICENSE` states original contracts retain original licenses; generated artifacts should be identified as injected.
- **SCONE-bench:** Each row is an exploit case with chain/block/address metadata. README states Apache-2.0; cases are confirmed incident-derived, not a general contract-label corpus.
- **SmartBugs Wild:** 47,398 source contracts, unlabelled for vulnerability ground truth. `LICENSE` is present; keep unlabeled records separate from annotated cohorts.
- **SmartBugs Curated:** 143 source contracts with category and vulnerable line arrays in `vulnerabilities.json`. `LICENSE` is Apache-2.0. It is a small curated benchmark and should not be represented as representative of all deployed contracts.

## Evaluation preparation

`datasets/normalized/schema.json` defines a dataset-neutral envelope. Manifests keep each dataset in its own cohort; Paper 1 annotation tables, DAppSCAN SWC findings, SolidiFI injected line records, and SCONE exploit cases have separate JSONL files. Curated keeps its original category/line payload. Use `duplicate_group` / `split_group` from exact Git blob IDs (or case identity for SCONE) so copies cannot cross partitions. Do not treat injected bugs, audit SWC findings, historical exploit cases, manually reviewed labels, and unlabeled Wild contracts as one interchangeable binary target. The manifests are dataset-separated normalized metadata copies that reference immutable source files; they avoid duplicating multi-gigabyte contract data. Run `python datasets/normalized/build_manifests.py`, then `python datasets/normalized/create_group_splits.py` to regenerate them. `group_splits.jsonl` contains 86,277 assignments to deterministic train/test partitions (68,700 train; 17,577 test); validation found zero groups assigned to both. The split grouping uses exact Git blob IDs across source datasets and chain/address identity for SCONE. Of 1,441 DAppSCAN SWC JSON annotation files, 948 source findings link to a Solidity blob; 493 bytecode findings remain in their own bytecode cohort and are grouped by annotation identity rather than falsely mapped to source.

## Additional annotation and archive checks

- Paper 1 annotation tables each contain 2,182 rows; `sample_of_interest.csv` has 2,167 unique contract IDs. The code-bearing CSV is retained as its own normalized record manifest. The difference from 2,181 Solidity files is not resolved as a one-to-one mapping; duplicate/overlapping instances are not dropped.
- SolidiFI `BugLog_*.csv` validation found 350 files and exactly 9,369 injection rows, including line locations and bug types. These are injected examples, not natural exploit confirmations.
- DAppSCAN SWC JSON parsing found 1,441 annotation files and 2,534 SWC entries. The two zero-byte `.sol` files are retained and marked in `dappscan.jsonl`; no malformed JSON annotations were reported.
- Curated `vulnerabilities.json` parses: 143 records, 207 vulnerability entries, 222 line references.
- SCONE CSV parses: 417 unique case names; `post_cutoff_12.csv` has 12 cases.
- SmartBugs Wild `contracts.csv.tar.gz` passed gzip/tar read; it contains a `contracts.csv` with 972,975 unique address rows. This is a broader address metadata table, not the 47,398 Solidity-file count.
- The worktree verifier checked every tracked path: Paper 1 4,342; DAppSCAN 31,443; SolidiFI benchmark 5,107; SCONE-bench 53; SmartBugs Curated 158; SmartBugs Wild 47,407. Missing files: 0 in every repository. Zero-byte files are enumerated above; no zero-byte `.sol` files occur outside the two DAppSCAN artifacts. Git object fsck passed for every repository.

## Repository commits

- Paper 1 annotated: `da079440bf2cf4fd803c864ef29aeea8a3da50c3`
- DAppSCAN: `66a56619c44770e05c2db600fa6468115ff0dcd5`
- SolidiFI-benchmark: `4b0573e1b3f7031396de6f48f7f3e7380222ad3a`
- SCONE-bench: `e23cab911996d75fa605633b0bf8891b6a5c4222`
- SmartBugs Wild: `91ec17573d3e0f42cc7d4a6d2883b941901c26e5`
- SmartBugs Curated: `230e649123477eff332742a59a1c7cc6dc286cab`

The SolidiFI tool repository is also present at `datasets/external/SolidiFI` (`ebb02e3c511a3c93975822101cbbbdaa12a33da0`), separate from the benchmark data.
