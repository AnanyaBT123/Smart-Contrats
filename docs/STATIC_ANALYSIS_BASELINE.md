# Static Analysis Baseline: Implementation Status

## Scope

This phase integrates Slither and SmartCheck as two independent, source-only analyzers. It does not train ML models, run dynamic exploit tests, or change files under `datasets/external/`.

The entry point is `static_analysis.baseline.analyze_contract(path, output_dir=...)`. Each adapter runs independently and returns its own status, version, elapsed time, exit code, error, raw output, and findings. The combined JSON report is written as `<contract_id>.json` when `output_dir` is provided. The Streamlit upload workflow now calls this baseline and writes per-contract reports to `reports/static_baseline/`.

## Finding schema

Findings use schema version 1.0 and contain:

- `contract_id`: SHA-256 of the exact source bytes.
- `analyzer_name`, `analyzer_version`.
- `vulnerability_category`, `swc_mapping`, `cwe_mapping`.
- `severity`, numeric `confidence` or null when a tool provides no calibrated value.
- `source_file`, `start_line`, `end_line` (nullable if the tool omits a location).
- `description`, `original_analyzer_output`.

The combined report keeps all individual findings. Correlation creates references to findings only when category, basename, and source line ranges agree within a small tolerance. Findings with missing locations are not merged. Category mappings are deliberately partial; unknown SmartCheck rules remain namespaced as `smartcheck:<rule>` rather than being assigned an invented vulnerability class. Some category-to-CWE links are broad taxonomy correspondences, not proof that the finding is a CWE instance.

## Installation

[Slither](https://github.com/crytic/slither) requires Python and a compatible Solidity compiler (`solc`) for the contract's compiler version. Its [JSON output format](https://github.com/crytic/slither/blob/master/docs/src/api/JSON-output.md) defines detector metadata and source mappings. In the active Python environment:

```powershell
python -m pip install slither-analyzer
```

Install/manage the matching compiler with `solc-select` or the compiler manager appropriate to your OS. The adapter invokes `slither <file> --json -`; Slither's JSON source mappings provide the line locations.

[SmartCheck](https://github.com/smartdec/smartcheck) upstream installation is:

```powershell
npm install -g @smartdec/smartcheck
```

The adapter invokes `smartcheck -p <file>`. Upstream marks SmartCheck deprecated since 2020, and its maintainers warn that analysis may be incorrect for Solidity 0.6.0 and later. Output is accepted as XML or as text lines containing both `ruleId` and `line`; an unrecognized nonempty output is preserved and marked `completed_unparsed`, with no findings fabricated. Version remains null if the executable does not return a recognizable version.

## Run

```powershell
python -m static_analysis.baseline path\to\Contract.sol --output-dir reports\static_baseline
```

The CLI prints the combined JSON report and saves it under the output directory. Missing tools, timeouts, parse failures, and nonzero exit statuses are reported independently per adapter.

## Test and dataset status

Automated unit tests are in `tests/test_static_baseline.py` and run without third-party test dependencies:

```powershell
python -m unittest tests.test_static_baseline -v
```

The tests cover Slither JSON normalization, SmartCheck XML/text parsing, independent adapter execution, line-based correlation, unavailable-tool behavior, and report writing.

Dataset smoke attempts were made against one SmartBugs Curated contract, one SolidiFI injected contract, and one SmartBugs Wild contract. At audit time, neither `slither` nor `smartcheck` was installed, so both adapters correctly returned `unavailable`; no dataset findings or accuracy claims are reported. The generated smoke reports are under `reports/static_baseline/dataset_smoke/`. These dataset types have different ground truth: Curated has category/line labels, SolidiFI has injected-bug locations, and Wild is unlabeled. They must not be pooled as interchangeable positives/negatives. Actual analyzer runs and tool-output validation remain pending installation of both executables (and a compatible `solc`).

## Known limitations

- SmartCheck is deprecated; its older parser and Solidity support limit interpretation on modern contracts.
- The normalization maps common Slither detector IDs and selected SmartCheck rule names; unknown rule IDs are retained without guessing a class.
- Tool-reported severity and confidence are not calibrated between analyzers. SmartCheck confidence is null where not provided.
- A missing source location prevents cross-analyzer correlation but never removes the underlying finding.
- Correlation is for navigation only; it does not merge or suppress findings.
- No full-corpus run was attempted: analyzer availability is absent, compiler versions vary widely, and Wild includes 47,398 unlabeled contracts.

## Implementation status

**Adapter layer, normalized schema, correlation, JSON reporting, frontend integration, documentation, and unit tests are implemented.** The seven unit tests pass. Real Slither/SmartCheck dataset analysis remains blocked until the tools and compatible Solidity compiler versions are installed; no findings are claimed from unavailable analyzers.

