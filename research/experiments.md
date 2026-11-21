# Experimental Setup & Protocol

## 1. Experimental Conditions

The benchmark compares three experimental conditions to isolate the value of dynamic analysis and machine learning:

### Condition A: Static Analysis Baseline
- **Pipeline:** Contract $\rightarrow$ Slither / AST Regex Pattern Matching $\rightarrow$ Decision.
- **Criteria:** Flagged if any reentrancy pattern or unchecked external call is identified.

### Condition B: Static Analysis + Machine Learning
- **Pipeline:** Contract $\rightarrow$ Static Analyzer $\rightarrow$ Feature Vector Extractor $\rightarrow$ Random Forest Classifier $\rightarrow$ Decision.
- **Criteria:** Flagged if static scanner triggers AND ML estimated vulnerability probability $\ge 0.50$.

### Condition C: Proposed Hybrid Framework
- **Pipeline:** Contract $\rightarrow$ Static Analysis $\rightarrow$ ML Estimation $\rightarrow$ Dynamic Exploit Synthesis $\rightarrow$ Local EVM Transaction Execution $\rightarrow$ Decision Engine.
- **Criteria:** Classified into `CONFIRMED_EXPLOITABLE`, `REFUTED`, or `UNDETERMINED`.

---

## 2. Evaluation Suite & Provenance

Contracts under evaluation comprise real and benchmark contracts designed to assess reentrancy behavior:

1. **`VulnerableVault.sol` (Ground Truth: Vulnerable):** Classic decentralized vault implementing external `.call{value: ...}("")` prior to balance mapping deduction.
2. **`SecureVault.sol` (Ground Truth: Secure):** Adheres strictly to the Checks-Effects-Interactions (CEI) design pattern (balance deducted before transfer).
3. **`SecureVaultGuard.sol` (Ground Truth: Secure):** Employs an inline reentrancy mutex lock (`nonReentrant` modifier) preventing reentrant invocations.
4. **`SimpleStorage.sol` (Ground Truth: Secure):** Pure data storage contract with no ether transfers, serving as a clean negative baseline.
5. **`TimestampDependency.sol` (Ground Truth: Non-reentrancy):** Features a lottery with block timestamp dependency; verifies that reentrancy detectors do not cross-flag unrelated vulnerabilities.

---

## 3. Evaluation Metrics

Metrics are computed against ground truth binary exploitability:

- **Accuracy:** $\frac{TP + TN}{TP + TN + FP + FN}$
- **Precision:** $\frac{TP}{TP + FP}$ (Quantifies false alarm reduction)
- **Recall (Sensitivity):** $\frac{TP}{TP + FN}$ (Measures detection completeness)
- **F1-Score:** $\frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$
- **False Positive Rate (FPR):** $\frac{FP}{FP + TN}$
- **False Negative Rate (FNR):** $\frac{FN}{FN + TP}$
- **Execution Latency:** Measured wall-clock time in milliseconds per contract.
