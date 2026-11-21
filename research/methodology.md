# Research Methodology

## Project Title
**Context-Aware Smart Contract Vulnerability Detection Using Static Analysis, Machine Learning, and Transaction-Level Dynamic Analysis**

---

## 1. Research Question & Hypothesis

### Central Research Question
> **Does combining static analysis and machine learning with transaction-level dynamic analysis improve the reliability of smart-contract vulnerability detection by reducing false positives and confirming whether suspected reentrancy vulnerabilities are actually exploitable under tested conditions?**

### Hypotheses
- **Alternative Hypothesis ($H_1$):** A hybrid detection framework that combines static analysis, machine learning, and transaction-level dynamic analysis reduces false-positive vulnerability reports compared with static analysis alone while maintaining effective detection of exploitable reentrancy vulnerabilities.
- **Null Hypothesis ($H_0$):** Adding transaction-level dynamic analysis does not significantly improve vulnerability detection reliability compared with static analysis alone.

---

## 2. Multi-Tier Framework Architecture

The framework operates in four sequential, coupled tiers:

```
[Solidity Contract]
        │
        ▼
[Tier 1: AST & Static Pattern Analysis] ────────┐
   - Detects external calls (.call{value})      │
   - Identifies Checks-Effects-Interactions bugs│
   - Identifies presence/absence of guards      │
        │                                       ▼
        ▼                           [Tier 2: Feature Extraction]
[Static Findings & AST Metrics]                 │
        │                                       ▼
        └───────────────────────────► [Tier 3: Machine Learning Model]
                                         - Random Forest & Logistic Regression
                                         - Estimates vulnerability probability
                                                │
                                                ▼
[Tier 4: Dynamic Transaction Execution] ◄───────┘
   - Automated Reentrancy Test Generator
   - Local EVM / Foundry-Anvil execution
   - Controlled Attacker Contract Deployment
   - Recursive Call Replay & Balance Ledger Tracking
        │
        ▼
[Evidence Collector & Multi-Criteria Decision Engine]
        │
   ┌────┴───────────────────────────┐
   ▼                                ▼                                ▼
CONFIRMED_EXPLOITABLE            REFUTED                       UNDETERMINED
(Attack sequence reproduced     (Exploit blocked/reverted;     (Execution halted;
 & funds extracted)              legitimate balance preserved)  incomplete trace)
```

---

## 3. Detailed Feature Dictionary

The feature extractor captures 25+ syntactic and semantic dimensions from Solidity contracts:

| Feature Name | Type | Description | Rationale |
|:---|:---:|:---|:---|
| `external_calls_count` | Integer | Total count of external invocations (`call`, `transfer`, `send`, `delegatecall`) | Quantifies attack surface exposure |
| `state_changes_after_call` | Binary | State variable/mapping write occurring textually after an external `.call` | Direct signature of CEI violation |
| `has_reentrancy_guard` | Binary | Presence of `nonReentrant` modifier or mutex flags (`_status`, `_locked`) | Defends against cross-function reentrancy |
| `uses_low_level_call` | Binary | Use of low-level `.call{value: ...}("")` forwarding custom gas | Primary medium for reentrant control flow transfer |
| `uses_transfer_or_send` | Binary | Use of `.transfer()` or `.send()` (capped at 2300 gas stipend) | Restricts reentrant execution depth |
| `checks_effects_interactions` | Binary | State variable updates executed prior to any external balance transfer | Security design pattern indicator |
| `payable_function_count` | Integer | Number of functions accepting raw ETH value | Measures contract funding entrypoints |
| `withdrawal_pattern` | Binary | Existence of `withdraw()`, `claim()`, or `payout()` functions | Identifies potential vault drain targets |
| `cyclomatic_complexity` | Float | Number of independent execution paths (branches + 1) | Reflects control flow complexity |
| `timestamp_dependency` | Binary | Usage of `block.timestamp` / `now` | Secondary vulnerability indicator (SWC-116) |

---

## 4. Controlled Dynamic Attack Methodology

### Attacker Specification (`ReentrancyAttacker.sol`)
1. **Target Attachment:** Attacker is initialised with the target vault's address.
2. **Initial Stake:** Attacker sends an initial deposit ($1.0\text{ ETH}$) to establish legitimate balance credentials.
3. **Trigger Phase:** Attacker calls `vault.withdraw(1.0 ETH)`.
4. **Interception Callback:** Target contract executes `msg.sender.call{value: 1.0 ETH}("")`, handing control flow over to `ReentrancyAttacker.receive()`.
5. **Reentrant Loop:** Before `vault.balances[msg.sender]` is decremented, `receive()` recursively invokes `vault.withdraw(1.0 ETH)` up to a controlled threshold (10 cycles).
6. **Balance Reconciliation:** Post-attack balances are inspected against legitimate amounts:
   $$\Delta_{\text{withdrawn}} = \text{Actual Withdrawal} - \text{Expected Withdrawal}$$
   If $\Delta_{\text{withdrawn}} > 0$ and execution succeeds without revert, the vulnerability is confirmed.

---

## 5. Decision Engine Axioms

- **Axiom 1 (Evidence-Based Confirmation):** A contract is marked `CONFIRMED_EXPLOITABLE` **if and only if** dynamic execution demonstrates successful recursive reentrancy and net fund extraction beyond legitimate entitlement.
- **Axiom 2 (Conservative Refutation):** A contract is marked `REFUTED` only when dynamic test execution finishes without error and proves the attack was successfully blocked by contract safeguards.
- **Axiom 3 (Graceful Fallback / Non-Falsification):** A failed dynamic test due to timeout, compilation failure, or missing dependencies must yield `UNDETERMINED`. The system never conflates "exploit failed to run" with "contract is safe".
