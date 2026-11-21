"""
Tests for the static analysis module.
Covers: analyze_contract(), extract_features(), and reentrancy detection logic.
"""
import pytest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analysis.static_analyzer import analyze_contract, extract_features

# ---------------------------------------------------------------------------
# Paths to contracts under test
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULNERABLE_VAULT = os.path.join(BASE_DIR, "contracts", "vulnerable", "VulnerableVault.sol")
SECURE_VAULT = os.path.join(BASE_DIR, "contracts", "secure", "SecureVault.sol")
SECURE_VAULT_GUARD = os.path.join(BASE_DIR, "contracts", "secure", "SecureVaultGuard.sol")
SIMPLE_STORAGE = os.path.join(BASE_DIR, "contracts", "vulnerable", "SimpleStorage.sol")


# ---------------------------------------------------------------------------
# analyze_contract tests
# ---------------------------------------------------------------------------

class TestAnalyzeContract:
    def test_vulnerable_vault_detected(self):
        """VulnerableVault.sol should be flagged with vulnerability_type='reentrancy'."""
        result = analyze_contract(VULNERABLE_VAULT)
        assert result is not None, "analyze_contract returned None for VulnerableVault"
        assert result.get("vulnerability_type") == "reentrancy", (
            f"Expected 'reentrancy', got '{result.get('vulnerability_type')}'"
        )
        assert result.get("is_vulnerable") is True

    def test_secure_vault_not_flagged(self):
        """SecureVault.sol should NOT be flagged for reentrancy (or severity is low/none)."""
        result = analyze_contract(SECURE_VAULT)
        assert result is not None, "analyze_contract returned None for SecureVault"
        # Either no reentrancy or severity is 'low' / 'none'
        if result.get("vulnerability_type") == "reentrancy":
            severity = result.get("severity", "none").lower()
            assert severity in ("low", "none", "informational"), (
                f"SecureVault flagged reentrancy with severity '{severity}'"
            )
        else:
            assert result.get("is_vulnerable") is False

    def test_secure_vault_guard_not_flagged(self):
        """SecureVaultGuard.sol (with nonReentrant) should NOT be flagged for reentrancy."""
        result = analyze_contract(SECURE_VAULT_GUARD)
        assert result is not None
        if result.get("vulnerability_type") == "reentrancy":
            severity = result.get("severity", "none").lower()
            assert severity in ("low", "none", "informational")
        else:
            assert result.get("is_vulnerable") is False

    def test_simple_storage_clean(self):
        """SimpleStorage.sol has no known vulnerabilities; should not be flagged."""
        result = analyze_contract(SIMPLE_STORAGE)
        assert result is not None
        assert result.get("is_vulnerable") is False

    def test_returns_required_keys(self):
        """analyze_contract result must contain the minimum required keys."""
        result = analyze_contract(VULNERABLE_VAULT)
        required_keys = {
            "contract_path", "vulnerability_type", "is_vulnerable",
            "severity", "confidence", "details"
        }
        for key in required_keys:
            assert key in result, f"Missing key '{key}' in analyze_contract result"

    def test_nonexistent_file_raises(self):
        """Passing a nonexistent path should raise FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            analyze_contract("/nonexistent/path/Contract.sol")

    def test_confidence_range(self):
        """Confidence score must be between 0.0 and 1.0."""
        result = analyze_contract(VULNERABLE_VAULT)
        confidence = result.get("confidence", -1)
        assert 0.0 <= confidence <= 1.0, f"Confidence out of range: {confidence}"


# ---------------------------------------------------------------------------
# extract_features tests
# ---------------------------------------------------------------------------

class TestExtractFeatures:
    def test_feature_extraction_vulnerable(self):
        """
        VulnerableVault features:
          state_update_after_external_call = 1  (bug present)
          reentrancy_guard_present         = 0  (no guard)
        """
        features = extract_features(VULNERABLE_VAULT)
        assert features is not None, "extract_features returned None for VulnerableVault"
        assert features.get("state_update_after_external_call") == 1, (
            "Expected state_update_after_external_call=1 for VulnerableVault"
        )
        assert features.get("reentrancy_guard_present") == 0, (
            "Expected reentrancy_guard_present=0 for VulnerableVault"
        )

    def test_feature_extraction_secure(self):
        """
        SecureVault features:
          state_update_after_external_call = 0  (CEI pattern observed)
          OR reentrancy_guard_present      = 1  (guard present)
        At least one of these must hold.
        """
        features = extract_features(SECURE_VAULT)
        assert features is not None, "extract_features returned None for SecureVault"
        cei_safe = features.get("state_update_after_external_call") == 0
        guard_present = features.get("reentrancy_guard_present") == 1
        assert cei_safe or guard_present, (
            "SecureVault should satisfy CEI or have a reentrancy guard; "
            f"got state_update_after_external_call={features.get('state_update_after_external_call')}, "
            f"reentrancy_guard_present={features.get('reentrancy_guard_present')}"
        )

    def test_feature_extraction_guard_contract(self):
        """SecureVaultGuard should have reentrancy_guard_present=1."""
        features = extract_features(SECURE_VAULT_GUARD)
        assert features is not None
        assert features.get("reentrancy_guard_present") == 1, (
            "Expected reentrancy_guard_present=1 for SecureVaultGuard"
        )

    def test_feature_dict_has_expected_keys(self):
        """Feature dict should contain all documented feature keys."""
        features = extract_features(VULNERABLE_VAULT)
        expected_keys = [
            "state_update_after_external_call",
            "reentrancy_guard_present",
            "external_call_present",
            "uses_transfer_or_send",
            "has_withdraw_function",
            "has_modifier",
            "function_count",
            "loc",
        ]
        for key in expected_keys:
            assert key in features, f"Missing feature key '{key}'"

    def test_feature_values_are_numeric(self):
        """All feature values must be int or float (no None, no strings)."""
        features = extract_features(VULNERABLE_VAULT)
        for key, val in features.items():
            assert isinstance(val, (int, float)), (
                f"Feature '{key}' has non-numeric value: {val!r}"
            )

    def test_simple_storage_external_call_absent(self):
        """SimpleStorage has no external calls; external_call_present should be 0."""
        features = extract_features(SIMPLE_STORAGE)
        assert features.get("external_call_present") == 0, (
            "SimpleStorage should have no external calls"
        )
