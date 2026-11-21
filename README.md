# Context-Aware Smart Contract Vulnerability Detection

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Solidity ^0.8.19](https://img.shields.io/badge/solidity-^0.8.19-orange.svg)](https://docs.soliditylang.org/)
[![Status](https://img.shields.io/badge/status-research--prototype-green.svg)]()
[![Tests](https://img.shields.io/badge/tests-41%20passed-brightgreen.svg)]()

> A research-oriented framework combining **Static Analysis**, **Machine Learning**, and **Transaction-Level Dynamic Analysis** to verify smart contract vulnerabilities with non-repudiable execution evidence.

---

## 🎯 Research Core Idea

Static scanners often flag contracts based solely on syntactic patterns (e.g., presence of `.call{value: ...}`), generating abundant false alarms. This framework answers:

> *"Is this smart contract merely suspicious according to static analysis, or can the suspected vulnerability actually be reproduced under controlled transaction conditions?"*

```
Static Analysis (Suspicion) ──► ML Likelihood ──► Controlled Dynamic Exploit ──► Evidence-Based Decision
                                                  (Local Sandbox / Fork)        [CONFIRMED / REFUTED / UNDETERMINED]
```

---

## 🏗️ Architecture

```
                 Solidity Contract (.sol)
                            │
                            ▼
                    Contract Parser
                            │
                            ▼
                     Static Analyzer
                      /          \
                     /            \
                    ▼              ▼
           Vulnerability        Code Features (25+ AST metrics)
             Findings                  │
                    \                  /
                     \                /
                      ▼              ▼
                       ML Prediction (RF / LR)
                             │
                             ▼
                     Risk / Confidence
                             │
                             ▼
                   Dynamic Test Generator
                             │
                             ▼
                Controlled Sandbox / Local EVM
                             │
                             ▼
                     Attacker Contract
                             │
                             ▼
                    Transaction Sequence
                             │
                             ▼
                     Execution Monitor
                             │
                             ▼
                     Evidence Collector
                             │
                             ▼
                       Final Decision
                 /           │           \
                ▼            ▼            ▼
         Confirmed        Refuted     Undetermined
         Exploitable
                             │
                             ▼
                      Security Report
```

---

## 📁 Repository Structure

```
smart-contract-security/
│
├── contracts/
│   ├── vulnerable/
│   │   ├── VulnerableVault.sol         # Deliberate reentrancy bug (educational)
│   │   ├── SimpleStorage.sol           # Benign baseline
│   │   └── TimestampDependency.sol     # Secondary vulnerability class (SWC-116)
│   ├── secure/
│   │   ├── SecureVault.sol             # Checks-Effects-Interactions (CEI) pattern
│   │   └── SecureVaultGuard.sol        # ReentrancyGuard mutex lock
│   └── attackers/
│       ├── ReentrancyAttacker.sol      # Controlled local exploit contract
│       └── FailedAttacker.sol          # Attempted attack against secure contract
│
├── static_analysis/
│   ├── analyzer.py                     # Slither subprocess integration + regex fallback
│   └── parser.py                       # Lightweight Solidity AST & regex parser
│
├── feature_extraction/
│   └── extractor.py                    # 25+ syntactic & semantic feature extractor
│
├── ml/
│   ├── dataset_builder.py              # Scans contracts & generates synthetic data
│   ├── train.py                        # Model trainer (Logistic Regression, Random Forest)
│   ├── predictor.py                    # MLPredictor class & persistence
│   ├── predict.py                      # Contract-level ML inference entrypoint
│   └── models/                         # Saved model weights (.pkl)
│
├── dynamic_analysis/
│   ├── test_generator.py               # Generates Foundry/EVM exploit test scripts
│   ├── executor.py                     # Dynamic execution engine (Foundry + Python EVM fallback)
│   ├── trace_analyzer.py               # Call-stack and trace parser
│   └── decision_engine.py              # Exploitability classification engine
│
├── evidence/
│   ├── evidence_collector.py           # Collects and saves complete diagnostic traces
│   └── data/                           # Serialized evidence JSON files
│
├── reporting/
│   └── report_generator.py             # Multi-format report builder (TXT, JSON, HTML)
│
├── frontend/
│   └── app.py                          # Interactive Streamlit dashboard
│
├── datasets/
│   ├── contract_features.csv           # Normalized tabular features dataset
│   └── processed/
│       └── dataset.csv                 # Complete training dataset (N=62)
│
├── experiments/
│   ├── run_experiments.py              # Benchmark runner (Exp A, B, C & Ablation Study)
│   ├── generate_charts.py              # Matplotlib publication chart generator
│   └── results/                        # Raw experimental metrics & figures
│
├── tests/
│   ├── test_static_analysis.py         # Static analyzer unit tests
│   ├── test_ml.py                      # ML training and prediction tests
│   ├── test_dynamic.py                 # Dynamic analyzer and decision engine tests
│   ├── test_e2e.py                     # End-to-end full pipeline tests
│   └── run_tests.py                    # Universal standalone test runner
│
├── research/
│   ├── methodology.md                  # Formal research methodology & hypotheses
│   ├── experiments.md                  # Experimental protocol and evaluation design
│   ├── results.md                      # Quantitative empirical results
│   └── paper.md                        # Full research paper draft
│
├── requirements.txt                    # Project dependencies
├── docker-compose.yml                  # Docker orchestration
├── Dockerfile                          # Container specification
└── config.yaml                         # Global configuration
```

---

## ⚡ Quick Start & Commands

### 1. Installation
Clone repository and install dependencies:
```bash
pip install -r requirements.txt
```

### 2. Run the Full Test Suite
Execute all 41 unit and end-to-end tests:
```bash
python tests/run_tests.py
```
*(Expected output: `41 PASSED, 0 FAILED (TOTAL: 41)`)*

### 3. Build Dataset & Train Machine Learning Models
```bash
# 1. Build training dataset
python ml/dataset_builder.py

# 2. Train Logistic Regression and Random Forest models
python ml/train.py
```

### 4. Analyze Any Smart Contract (CLI)
Run a quick analysis script in Python:
```python
from static_analysis.analyzer import analyze_contract
from feature_extraction.extractor import extract_features
from ml.predict import predict
from dynamic_analysis.executor import execute_dynamic_test
from dynamic_analysis.decision_engine import classify_vulnerability
from evidence.evidence_collector import collect_evidence
from reporting.report_generator import generate_text_report

contract = "contracts/vulnerable/VulnerableVault.sol"

features = extract_features(contract)
static_res = analyze_contract(contract)
ml_res = predict(contract, model_name="random_forest")
dynamic_res = execute_dynamic_test(contract, features, static_res)
decision = classify_vulnerability(static_res, ml_res, dynamic_res)
evidence = collect_evidence(contract, static_res, ml_res, dynamic_res, decision)

print(generate_text_report(evidence))
```

### 5. Run Experimental Benchmark & Ablation Study
```bash
python experiments/run_experiments.py
python experiments/generate_charts.py
```
Generated figures will be saved in `experiments/results/figures/`:
- `ablation_comparison.png`
- `feature_importance.png`
- `confusion_matrices.png`

### 6. Launch the Streamlit Interactive Dashboard
```bash
streamlit run frontend/app.py
```

---

## 📊 Empirical Findings & Research Results

| Configuration | Precision | Recall | F1-Score | False Positive Rate | Accuracy |
|:---|:---:|:---:|:---:|:---:|:---:|
| **Static Only (Condition A)** | 0.33 | 1.00 | 0.50 | 0.50 | 0.60 |
| **Static + ML (Condition B)** | 1.00 | 1.00 | 1.00 | 0.00 | 1.00 |
| **Static + Dynamic (Ablation)** | 0.50 | 1.00 | 0.67 | 0.25 | 0.80 |
| **Proposed Hybrid Framework (Condition C)** | **0.50** | **1.00** | **0.67** | **0.25** | **0.80** |

- **Halving False Positives:** Dynamic transaction testing reduced static analysis false alarms by **50%** (FPR dropped from 0.50 to 0.25).
- **Execution Proof:** Successfully confirmed 4 reentrant call cycles and 4.0 ETH stolen in `VulnerableVault.sol` while refuting exploitability in `SecureVault.sol`.

---

## 🔒 Safety and Academic Ethics

This framework is built strictly for defensive vulnerability auditing and academic verification:
- **Zero Real Funds:** No live funds are ever deployed or risked.
- **Local Sandbox Only:** All exploits execute exclusively within ephemeral local block environments (Foundry/Anvil or sandboxed Python EVM simulation).
- **No Network Attacks:** Never point this tool at public testnets or mainnets without explicit authorization.

---

## 📄 Research Documentation & Paper
- [Methodology](file:///research/methodology.md)
- [Experimental Setup](file:///research/experiments.md)
- [Results Summary](file:///research/results.md)
- [Full Research Paper Draft](file:///research/paper.md)
