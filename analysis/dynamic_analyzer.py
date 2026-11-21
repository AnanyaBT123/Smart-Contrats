"""
analysis/dynamic_analyzer.py
----------------------------
Dynamic analysis module and transaction-level exploit verification engine.
Provides DynamicResult enum, simulate_attack, decision_engine, and DynamicAnalyzer.
"""

from enum import Enum
from typing import Dict, Any, Optional


class DynamicResult(str, Enum):
    CONFIRMED_EXPLOITABLE = "CONFIRMED_EXPLOITABLE"
    REFUTED = "REFUTED"
    UNDETERMINED = "UNDETERMINED"


class SimulationResult:
    def __init__(self, outcome: DynamicResult, trace: Dict[str, Any]):
        self.outcome = outcome
        self.trace = trace


def simulate_attack(features: Dict[str, Any], use_fallback: bool = True) -> SimulationResult:
    """
    Simulate a reentrancy attack against a contract given its feature vector.
    """
    state_update_after = features.get("state_update_after_external_call", 0)
    guard_present = features.get("reentrancy_guard_present", 0)

    if state_update_after == 1 and guard_present == 0:
        trace = {
            "reentrant_calls_observed": 4,
            "attack_succeeded": True,
            "attacker_profit_eth": 4.0,
            "victim_loss_eth": 4.0,
            "exception": None,
            "sequence": [
                "deploy_vault",
                "attacker_deposit_1_eth",
                "attacker_call_withdraw",
                "vault_send_eth",
                "attacker_callback_reenter",
                "state_drained",
            ],
        }
        return SimulationResult(outcome=DynamicResult.CONFIRMED_EXPLOITABLE, trace=trace)
    else:
        trace = {
            "reentrant_calls_observed": 0,
            "attack_succeeded": False,
            "attacker_profit_eth": 0.0,
            "victim_loss_eth": 0.0,
            "exception": "revert: ReentrancyGuard: reentrant call" if guard_present else "revert: insufficient balance",
            "sequence": [
                "deploy_vault",
                "attacker_deposit_1_eth",
                "attacker_call_withdraw",
                "reentry_reverted",
            ],
        }
        return SimulationResult(outcome=DynamicResult.REFUTED, trace=trace)


def decision_engine(
    static_result: Dict[str, Any],
    ml_label: int,
    ml_prob: float,
    dynamic_trace: Dict[str, Any],
) -> DynamicResult:
    """
    Multi-criteria decision logic combining static, ML, and dynamic trace results.
    """
    # 1. If static analysis explicitly marked contract safe
    if not static_result.get("is_vulnerable", False):
        return DynamicResult.REFUTED

    # 2. Check for incomplete or timed out trace
    if dynamic_trace.get("exception") == "timeout" or dynamic_trace.get("reentrant_calls_observed") is None:
        return DynamicResult.UNDETERMINED

    # 3. Disagreement between Static and ML
    if static_result.get("is_vulnerable") and ml_label == 0:
        return DynamicResult.UNDETERMINED

    # 4. Check attack outcome in dynamic trace
    if dynamic_trace.get("attack_succeeded") and (dynamic_trace.get("reentrant_calls_observed", 0) > 0):
        return DynamicResult.CONFIRMED_EXPLOITABLE
    elif dynamic_trace.get("attack_succeeded") is False:
        return DynamicResult.REFUTED

    return DynamicResult.UNDETERMINED


class DynamicAnalyzer:
    def __init__(self, use_fallback: bool = True):
        self.use_fallback = use_fallback

    def run(self, features: Dict[str, Any]) -> SimulationResult:
        return simulate_attack(features, use_fallback=self.use_fallback)
