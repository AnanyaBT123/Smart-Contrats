"""
dynamic_analysis/decision_engine.py
-----------------------------------
Decision engine for multi-tier smart contract vulnerability assessment.
Combines Static Analysis, Machine Learning Confidence, and Transaction-Level
Dynamic Execution traces to make an evidence-based final classification:
- CONFIRMED_EXPLOITABLE
- REFUTED
- UNDETERMINED
"""

from typing import Dict, Any, List


def classify_vulnerability(
    static_findings: Dict[str, Any],
    ml_prediction: Dict[str, Any],
    dynamic_results: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Classify vulnerability based on static findings, ML prediction, and dynamic trace.

    Exploitability Logic:
    1. CONFIRMED_EXPLOITABLE:
       - Dynamic testing was able to execute reentrant calls (> 0)
       - Attacker withdrew more ETH than legitimate balance (actual_withdrawal > expected_withdrawal)
       - Dynamic simulation/Foundry finished with attack success
    2. REFUTED:
       - Dynamic test completed successfully without runtime environment failure
       - Attacker was NOT able to extract extra funds (actual_withdrawal <= expected_withdrawal)
       - Reentrancy guard or CEI pattern prevented reentrancy
    3. UNDETERMINED:
       - Dynamic testing encountered an environment or execution error
       - Incomplete test environment or inconclusive trace
    """
    reasoning: List[str] = []

    # 1. Parse dynamic test results
    dynamic_success = dynamic_results.get("success", False)
    dynamic_error = dynamic_results.get("error")
    reentrant_calls = dynamic_results.get("reentrant_calls", 0)
    expected_w = dynamic_results.get("expected_withdrawal", 0.0)
    actual_w = dynamic_results.get("actual_withdrawal", 0.0)
    attacker_gain = dynamic_results.get("attacker_gain", 0.0)

    # 2. Parse static analysis
    static_flagged = False
    static_vuln = "none"
    if isinstance(static_findings, dict):
        if static_findings.get("is_vulnerable"):
            static_flagged = True
            static_vuln = static_findings.get("vulnerability_type", "reentrancy")
        elif static_findings.get("findings"):
            static_flagged = len(static_findings.get("findings", [])) > 0
            if static_flagged:
                static_vuln = static_findings["findings"][0].get("vulnerability_type", "reentrancy")
        elif static_findings.get("vulnerability_type") == "reentrancy":
            static_flagged = True
            static_vuln = "reentrancy"

    # 3. Parse ML prediction
    ml_prob_vuln = 0.0
    if isinstance(ml_prediction, dict):
        ml_prob_vuln = ml_prediction.get("probability_vulnerable", 0.0)
        if ml_prob_vuln == 0.0 and ml_prediction.get("predicted_label") == 1:
            ml_prob_vuln = 0.85

    # 4. Multi-stage decision synthesis
    classification = "UNDETERMINED"
    severity = "NONE"
    confidence = 0.5

    if not dynamic_success and dynamic_error:
        classification = "UNDETERMINED"
        severity = "MEDIUM" if (static_flagged or ml_prob_vuln > 0.5) else "LOW"
        confidence = 0.4
        reasoning.append(f"Dynamic execution incomplete or failed: {dynamic_error}")
        if static_flagged:
            reasoning.append("Static analysis flagged suspicious pattern, but dynamic confirmation is pending.")

    elif reentrant_calls > 0 and actual_w > expected_w:
        classification = "CONFIRMED_EXPLOITABLE"
        severity = "HIGH"
        confidence = min(0.99, 0.80 + 0.15 * ml_prob_vuln)
        reasoning.append(
            f"Dynamic transaction replay executed {reentrant_calls} recursive call(s)."
        )
        reasoning.append(
            f"Attacker successfully drained {actual_w} ETH (expected legitimate: {expected_w} ETH, net gain: {attacker_gain} ETH)."
        )
        if static_flagged:
            reasoning.append("Static scanner identified external call before state update.")
        if ml_prob_vuln > 0.5:
            reasoning.append(f"Machine learning model estimated {ml_prob_vuln*100:.1f}% vulnerability probability.")

    elif dynamic_success and actual_w <= expected_w:
        classification = "REFUTED"
        severity = "NONE"
        confidence = 0.92
        reasoning.append("Dynamic testing confirmed reentrancy attempt reverted or was blocked.")
        reasoning.append(
            f"Attacker withdrawal restricted to legitimate amount ({actual_w} ETH <= {expected_w} ETH)."
        )
        if static_flagged:
            reasoning.append(
                "Static analysis generated a false positive; dynamic transaction analysis refuted exploitability."
            )
        else:
            reasoning.append("Both static analysis and dynamic analysis confirmed contract safety.")

    else:
        classification = "UNDETERMINED"
        severity = "LOW"
        confidence = 0.5
        reasoning.append("Execution trace is inconclusive under current local test conditions.")

    return {
        "classification": classification,
        "severity": severity,
        "confidence_score": round(confidence, 3),
        "reasoning": reasoning,
        "static_contributed": static_flagged,
        "ml_contributed": ml_prob_vuln > 0.5,
        "dynamic_contributed": dynamic_success,
        "reentrant_calls": reentrant_calls,
        "expected_withdrawal": expected_w,
        "actual_withdrawal": actual_w,
        "attacker_gain": attacker_gain,
    }
