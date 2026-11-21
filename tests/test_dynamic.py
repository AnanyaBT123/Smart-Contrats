"""
Tests for the dynamic analysis module.
Covers: simulation outcomes, decision-engine logic, and edge-case handling.
"""
import pytest
import sys
import os
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analysis.dynamic_analyzer import (
    DynamicAnalyzer,
    simulate_attack,
    decision_engine,
    DynamicResult,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Feature vectors
VULNERABLE_FEATURES = {
    "state_update_after_external_call": 1,
    "reentrancy_guard_present": 0,
    "external_call_present": 1,
    "uses_transfer_or_send": 0,
    "has_withdraw_function": 1,
    "has_modifier": 0,
    "function_count": 3,
    "loc": 45,
}

SECURE_FEATURES = {
    "state_update_after_external_call": 0,
    "reentrancy_guard_present": 1,
    "external_call_present": 1,
    "uses_transfer_or_send": 1,
    "has_withdraw_function": 1,
    "has_modifier": 1,
    "function_count": 3,
    "loc": 50,
}

# Canonical mock trace structures
EXPLOITABLE_TRACE = {
    "reentrant_calls_observed": 5,
    "attack_succeeded": True,
    "attacker_profit_eth": 9.0,
    "victim_loss_eth": 9.0,
    "exception": None,
}

FAILED_TRACE = {
    "reentrant_calls_observed": 0,
    "attack_succeeded": False,
    "attacker_profit_eth": 0.0,
    "victim_loss_eth": 0.0,
    "exception": "revert: ReentrancyGuard: reentrant call",
}

INCOMPLETE_TRACE = {
    "reentrant_calls_observed": None,
    "attack_succeeded": None,
    "attacker_profit_eth": None,
    "victim_loss_eth": None,
    "exception": "timeout",
}


# ---------------------------------------------------------------------------
# simulate_attack tests
# ---------------------------------------------------------------------------

class TestSimulateAttack:
    def test_simulation_vulnerable(self):
        """
        VulnerableVault-like features should produce CONFIRMED_EXPLOITABLE.
        (Uses the fallback simulator when Foundry/Anvil is unavailable.)
        """
        result = simulate_attack(VULNERABLE_FEATURES, use_fallback=True)
        assert result.outcome == DynamicResult.CONFIRMED_EXPLOITABLE, (
            f"Expected CONFIRMED_EXPLOITABLE for vulnerable features, got {result.outcome}"
        )

    def test_simulation_secure(self):
        """
        SecureVault-like features should produce REFUTED or UNDETERMINED.
        It must NOT produce CONFIRMED_EXPLOITABLE.
        """
        result = simulate_attack(SECURE_FEATURES, use_fallback=True)
        assert result.outcome in (DynamicResult.REFUTED, DynamicResult.UNDETERMINED), (
            f"SecureVault should not be CONFIRMED_EXPLOITABLE; got {result.outcome}"
        )

    def test_simulation_returns_trace(self):
        """simulate_attack must return an object with a non-None trace field."""
        result = simulate_attack(VULNERABLE_FEATURES, use_fallback=True)
        assert result.trace is not None, "Expected a trace dict in simulation result"

    def test_simulation_records_reentrant_calls(self):
        """
        For the vulnerable case the trace should record at least one reentrant call.
        """
        result = simulate_attack(VULNERABLE_FEATURES, use_fallback=True)
        calls = result.trace.get("reentrant_calls_observed", 0)
        assert calls >= 1, f"Expected >=1 reentrant call; trace={result.trace}"


# ---------------------------------------------------------------------------
# decision_engine tests
# ---------------------------------------------------------------------------

class TestDecisionEngine:
    def test_decision_engine_confirmed(self):
        """
        Static=reentrancy + ML=1 + exploitable trace → CONFIRMED_EXPLOITABLE.
        """
        result = decision_engine(
            static_result={"vulnerability_type": "reentrancy", "is_vulnerable": True},
            ml_label=1,
            ml_prob=0.92,
            dynamic_trace=EXPLOITABLE_TRACE,
        )
        assert result == DynamicResult.CONFIRMED_EXPLOITABLE, (
            f"Expected CONFIRMED_EXPLOITABLE; got {result}"
        )

    def test_decision_engine_refuted(self):
        """
        Static=reentrancy + ML=1 + attack-failed trace → REFUTED.
        """
        result = decision_engine(
            static_result={"vulnerability_type": "reentrancy", "is_vulnerable": True},
            ml_label=1,
            ml_prob=0.75,
            dynamic_trace=FAILED_TRACE,
        )
        assert result == DynamicResult.REFUTED, (
            f"Expected REFUTED; got {result}"
        )

    def test_decision_engine_no_vulnerability(self):
        """
        If static says not vulnerable, result should be REFUTED regardless of trace.
        """
        result = decision_engine(
            static_result={"vulnerability_type": None, "is_vulnerable": False},
            ml_label=0,
            ml_prob=0.1,
            dynamic_trace=FAILED_TRACE,
        )
        assert result == DynamicResult.REFUTED, (
            f"Expected REFUTED for non-vulnerable contract; got {result}"
        )

    def test_undetermined_incomplete(self):
        """
        Incomplete / timed-out trace results → UNDETERMINED.
        """
        result = decision_engine(
            static_result={"vulnerability_type": "reentrancy", "is_vulnerable": True},
            ml_label=1,
            ml_prob=0.80,
            dynamic_trace=INCOMPLETE_TRACE,
        )
        assert result == DynamicResult.UNDETERMINED, (
            f"Expected UNDETERMINED for incomplete trace; got {result}"
        )

    def test_undetermined_ml_disagrees(self):
        """
        Static says vulnerable but ML says safe → UNDETERMINED (disagreement).
        """
        result = decision_engine(
            static_result={"vulnerability_type": "reentrancy", "is_vulnerable": True},
            ml_label=0,
            ml_prob=0.2,
            dynamic_trace=INCOMPLETE_TRACE,
        )
        assert result == DynamicResult.UNDETERMINED, (
            f"Expected UNDETERMINED when static/ML disagree; got {result}"
        )

    def test_decision_engine_returns_enum(self):
        """decision_engine must always return a DynamicResult enum member."""
        result = decision_engine(
            static_result={"vulnerability_type": "reentrancy", "is_vulnerable": True},
            ml_label=1,
            ml_prob=0.9,
            dynamic_trace=EXPLOITABLE_TRACE,
        )
        assert isinstance(result, DynamicResult), (
            f"decision_engine should return DynamicResult; got {type(result)}"
        )


# ---------------------------------------------------------------------------
# DynamicAnalyzer class tests
# ---------------------------------------------------------------------------

class TestDynamicAnalyzer:
    def test_analyzer_instantiates(self):
        """DynamicAnalyzer should instantiate without errors."""
        analyzer = DynamicAnalyzer()
        assert analyzer is not None

    def test_analyzer_run_vulnerable(self):
        """
        DynamicAnalyzer.run() on vulnerable features should return CONFIRMED_EXPLOITABLE.
        """
        analyzer = DynamicAnalyzer(use_fallback=True)
        result = analyzer.run(VULNERABLE_FEATURES)
        assert result.outcome == DynamicResult.CONFIRMED_EXPLOITABLE

    def test_analyzer_run_secure(self):
        """
        DynamicAnalyzer.run() on secure features should not return CONFIRMED_EXPLOITABLE.
        """
        analyzer = DynamicAnalyzer(use_fallback=True)
        result = analyzer.run(SECURE_FEATURES)
        assert result.outcome in (DynamicResult.REFUTED, DynamicResult.UNDETERMINED)
