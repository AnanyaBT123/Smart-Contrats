"""
tests/test_e2e.py
-----------------
End-to-end pipeline integration tests.
Tests the complete multi-tier flow from Solidity contract to final decision:
1. Contract Ingestion
2. Static Analysis
3. Feature Extraction
4. ML Probability Estimation
5. Dynamic Execution
6. Evidence Collection
7. Decision Classification & Report Generation
"""

import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from static_analysis.analyzer import analyze_contract
from feature_extraction.extractor import extract_features
from ml.predict import predict
from dynamic_analysis.executor import execute_dynamic_test
from dynamic_analysis.decision_engine import classify_vulnerability
from evidence.evidence_collector import collect_evidence
from reporting.report_generator import generate_text_report

VULNERABLE_VAULT = os.path.join(BASE_DIR, "contracts", "vulnerable", "VulnerableVault.sol")
SECURE_VAULT = os.path.join(BASE_DIR, "contracts", "secure", "SecureVault.sol")
SECURE_GUARD = os.path.join(BASE_DIR, "contracts", "secure", "SecureVaultGuard.sol")


def test_e2e_vulnerable_pipeline():
    """Verify that VulnerableVault.sol produces CONFIRMED_EXPLOITABLE through end-to-end pipeline."""
    # 1. Feature extraction
    features = extract_features(VULNERABLE_VAULT)
    assert features["state_update_after_external_call"] == 1
    assert features["reentrancy_guard_present"] == 0

    # 2. Static analysis
    static_result = analyze_contract(VULNERABLE_VAULT)
    assert static_result is not None

    # 3. ML Prediction
    ml_result = predict(VULNERABLE_VAULT, model_name="random_forest")
    assert ml_result["probability_vulnerable"] >= 0.5

    # 4. Dynamic Execution
    dynamic_result = execute_dynamic_test(VULNERABLE_VAULT, features, static_result)
    assert dynamic_result["reentrant_calls"] > 0
    assert dynamic_result["actual_withdrawal"] > dynamic_result["expected_withdrawal"]

    # 5. Final Classification
    decision = classify_vulnerability(static_result, ml_result, dynamic_result)
    assert decision["classification"] == "CONFIRMED_EXPLOITABLE"
    assert decision["severity"] == "HIGH"

    # 6. Evidence & Reporting
    evidence = collect_evidence(VULNERABLE_VAULT, static_result, ml_result, dynamic_result, decision)
    report_text = generate_text_report(evidence)
    assert "CONFIRMED EXPLOITABLE" in report_text
    assert "VulnerableVault.sol" in report_text


def test_e2e_secure_pipeline():
    """Verify that SecureVault.sol is REFUTED and not CONFIRMED_EXPLOITABLE."""
    # 1. Feature extraction
    features = extract_features(SECURE_VAULT)
    assert features["state_update_after_external_call"] == 0

    # 2. Static analysis
    static_result = analyze_contract(SECURE_VAULT)

    # 3. ML Prediction
    # The shipped model is trained on the consolidated corpus (2497/2982 train
    # rows labelled vulnerable) whose metadata records
    # "target_is_exploitability": false, so its score is a vulnerability-condition
    # prior, not an exploitability verdict: it rates SecureVault high. Assert the
    # prediction is well formed here; the secure verdict is produced by dynamic
    # execution and the decision engine in steps 4 and 5.
    ml_result = predict(SECURE_VAULT, model_name="random_forest")
    assert 0.0 <= ml_result["probability_vulnerable"] <= 1.0
    assert ml_result["predicted_label"] == int(
        ml_result["probability_vulnerable"] > 0.5
    )

    # 4. Dynamic Execution
    dynamic_result = execute_dynamic_test(SECURE_VAULT, features, static_result)
    assert dynamic_result["actual_withdrawal"] <= dynamic_result["expected_withdrawal"]

    # 5. Final Classification
    decision = classify_vulnerability(static_result, ml_result, dynamic_result)
    assert decision["classification"] == "REFUTED"

    # 6. Evidence & Reporting
    evidence = collect_evidence(SECURE_VAULT, static_result, ml_result, dynamic_result, decision)
    assert evidence["result"] == "REFUTED"


def test_e2e_undetermined_when_execution_fails():
    """Verify that execution failure produces UNDETERMINED, never blindly marking safe."""
    features = extract_features(VULNERABLE_VAULT)
    static_result = {"vulnerability_type": "reentrancy", "is_vulnerable": True}
    ml_result = {"probability_vulnerable": 0.88, "predicted_label": 1}
    dynamic_result = {
        "success": False,
        "error": "Blockchain fork RPC timed out / node unresponsive",
        "reentrant_calls": 0,
        "expected_withdrawal": 1.0,
        "actual_withdrawal": 0.0,
    }

    decision = classify_vulnerability(static_result, ml_result, dynamic_result)
    assert decision["classification"] == "UNDETERMINED"
    assert "Dynamic execution incomplete" in decision["reasoning"][0]


if __name__ == "__main__":
    test_e2e_vulnerable_pipeline()
    test_e2e_secure_pipeline()
    test_e2e_undetermined_when_execution_fails()
    print("ALL E2E INTEGRATION TESTS PASSED SUCCESSFULLY!")
