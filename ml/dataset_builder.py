"""
Dataset builder for smart contract vulnerability detection.

Scans contracts/ directory, extracts features, applies heuristic labels,
and augments with a synthetic dataset for training.
"""

import os
import sys
import re
import random
import logging
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd

# Allow imports from project root
_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Feature column names (kept in sync with feature_extraction/extractor.py).
# If the extractor is available we delegate to it; otherwise we fall back to
# our own regex-based extraction so the module stays self-contained.
# ---------------------------------------------------------------------------
FEATURE_COLUMNS = [
    "external_calls_count",
    "state_changes_after_call",
    "has_reentrancy_guard",
    "uses_transfer_or_send",
    "uses_low_level_call",
    "checks_effects_interactions",
    "recursive_call_depth",
    "eth_balance_checks",
    "modifier_count",
    "function_count",
    "payable_function_count",
    "require_statements",
    "assert_statements",
    "emit_events",
    "contract_line_count",
    "state_variable_count",
    "mapping_count",
    "timestamp_dependency",
    "tx_origin_usage",
    "selfdestruct_present",
    "delegatecall_present",
    "integer_overflow_risk",
    "unchecked_return_value",
    "access_control_present",
    "withdrawal_pattern",
]


# ---------------------------------------------------------------------------
# Internal feature extractor (regex-based fallback)
# ---------------------------------------------------------------------------

def _extract_features_local(sol_source: str) -> dict:
    """
    Extract features from Solidity source code using regex heuristics.
    Returns a dict matching FEATURE_COLUMNS.
    """
    src = sol_source

    # Count external calls
    ext_calls = len(re.findall(r"\.(call|delegatecall|send|transfer)\s*[({]", src))
    low_level_calls = len(re.findall(r"\.call\s*[({]", src))

    # State changes: assignments after a call pattern (simplified)
    state_changes_after = 1 if re.search(
        r"\.call\b.*?\n(?:.*\n){0,5}.*\b\w+\s*[-+]?=", src, re.DOTALL
    ) else 0

    # Reentrancy guard / nonReentrant modifier
    has_guard = 1 if re.search(r"nonReentrant|ReentrancyGuard|_status\s*=", src) else 0

    uses_transfer_send = 1 if re.search(r"\.(transfer|send)\s*\(", src) else 0
    uses_low_level = 1 if low_level_calls > 0 else 0

    # Checks-Effects-Interactions: balance updated before call
    # Heuristic: if assignment to mapping/balance before .call
    cei = 0
    if re.search(r"balances?\[.*?\]\s*[-]?=.*?;\s*.*\.call", src, re.DOTALL):
        # Update comes before call
        m_update = re.search(r"balances?\[.*?\]\s*[-]?=", src)
        m_call = re.search(r"\.call\s*[({]", src)
        if m_update and m_call and m_update.start() < m_call.start():
            cei = 1
    elif not uses_low_level:
        # No low-level calls → assume CEI by default
        cei = 1

    recursive_depth = min(len(re.findall(r"\bfunction\b.*?\{", src, re.DOTALL)), 5)

    eth_balance_checks = len(re.findall(r"\.balance\b|msg\.value\b", src))
    modifier_count = len(re.findall(r"\bmodifier\b\s+\w+", src))
    function_count = len(re.findall(r"\bfunction\b\s+\w+", src))
    payable_count = len(re.findall(r"\bpayable\b", src))
    require_stmts = len(re.findall(r"\brequire\s*\(", src))
    assert_stmts = len(re.findall(r"\bassert\s*\(", src))
    emit_events = len(re.findall(r"\bemit\b\s+\w+", src))
    line_count = src.count("\n") + 1
    state_vars = len(re.findall(r"^\s*(uint|int|address|bool|bytes|string|mapping)\b", src, re.MULTILINE))
    mapping_count = len(re.findall(r"\bmapping\s*\(", src))
    timestamp_dep = 1 if re.search(r"block\.timestamp|now\b", src) else 0
    tx_origin = 1 if re.search(r"tx\.origin", src) else 0
    selfdestruct = 1 if re.search(r"\bselfdestruct\b|\bsuicide\b", src) else 0
    delegatecall = 1 if re.search(r"\.delegatecall\s*[({]", src) else 0
    overflow_risk = 1 if (
        re.search(r"\bunchecked\b", src) or
        (not re.search(r"SafeMath|pragma solidity \^0\.[89]", src) and
         re.search(r"\+\+|\+=|\-=|\*=", src))
    ) else 0
    unchecked_ret = 1 if re.search(r"\.call\s*\(.*?\)\s*;", src) else 0
    access_control = 1 if re.search(r"\bOwnable\b|\bonlyOwner\b|\brole\b|\bACL\b|require\s*\(\s*msg\.sender", src) else 0
    withdrawal = 1 if re.search(r"\bwithdraw\b|\bpull\b", src) else 0

    return {
        "external_calls_count": ext_calls,
        "state_changes_after_call": state_changes_after,
        "has_reentrancy_guard": has_guard,
        "uses_transfer_or_send": uses_transfer_send,
        "uses_low_level_call": uses_low_level,
        "checks_effects_interactions": cei,
        "recursive_call_depth": recursive_depth,
        "eth_balance_checks": eth_balance_checks,
        "modifier_count": modifier_count,
        "function_count": function_count,
        "payable_function_count": payable_count,
        "require_statements": require_stmts,
        "assert_statements": assert_stmts,
        "emit_events": emit_events,
        "contract_line_count": line_count,
        "state_variable_count": state_vars,
        "mapping_count": mapping_count,
        "timestamp_dependency": timestamp_dep,
        "tx_origin_usage": tx_origin,
        "selfdestruct_present": selfdestruct,
        "delegatecall_present": delegatecall,
        "integer_overflow_risk": overflow_risk,
        "unchecked_return_value": unchecked_ret,
        "access_control_present": access_control,
        "withdrawal_pattern": withdrawal,
    }


def _try_import_extractor():
    """Try to import the project's feature extractor; return None on failure."""
    try:
        from feature_extraction.extractor import extract_features  # type: ignore
        return extract_features
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Labelling heuristics
# ---------------------------------------------------------------------------

VULNERABILITY_KEYWORDS = {
    "reentrancy": ["reentrancy", "reentrant", "reenter", "reentrant"],
    "timestamp": ["timestamp", "timedependency", "time_dependency"],
    "overflow": ["overflow", "underflow", "integer"],
    "access_control": ["access", "unauthorized", "privilege"],
    "selfdestruct": ["selfdestruct", "suicide"],
    "delegatecall": ["delegatecall", "delegate"],
}


def _infer_vulnerability_type(contract_name: str, features: dict) -> str:
    lower = contract_name.lower()
    for vtype, keywords in VULNERABILITY_KEYWORDS.items():
        if any(kw in lower for kw in keywords):
            return vtype
    # feature-based inference
    if features.get("state_changes_after_call", 0) and features.get("uses_low_level_call", 0):
        return "reentrancy"
    if features.get("timestamp_dependency", 0):
        return "timestamp"
    if features.get("delegatecall_present", 0):
        return "delegatecall"
    if features.get("selfdestruct_present", 0):
        return "selfdestruct"
    if features.get("integer_overflow_risk", 0):
        return "overflow"
    return "none"


def label_contract(sol_file: str, features: dict) -> int:
    """
    Assign a vulnerability label (1=vulnerable, 0=secure) to a contract.

    Heuristics (in priority order):
    1. Contract name contains 'Vulnerable' → 1
    2. Contract name contains 'Secure' or 'Safe' → 0
    3. Reentrancy pattern: state_changes_after_call=1 AND uses_low_level_call=1
       AND checks_effects_interactions=0 AND has_reentrancy_guard=0 → 1
    4. Otherwise → 0
    """
    name = os.path.basename(sol_file)
    lower_name = name.lower()

    if "vulnerable" in lower_name or "attacker" in lower_name:
        return 1

    if any(kw in lower_name for kw in ("secure", "safe", "guard")):
        return 0

    if (
        features.get("state_changes_after_call", 0) == 1
        and features.get("uses_low_level_call", 0) == 1
        and features.get("checks_effects_interactions", 0) == 0
        and features.get("has_reentrancy_guard", 0) == 0
    ):
        return 1

    return 0


# ---------------------------------------------------------------------------
# Synthetic dataset generation
# ---------------------------------------------------------------------------

def generate_synthetic_dataset(
    n_vulnerable: int = 25,
    n_secure: int = 25,
    random_seed: int = 42,
) -> pd.DataFrame:
    """
    Generate a synthetic labeled dataset of smart contract feature vectors.

    Returns a DataFrame with columns: contract_name, label, vulnerability_type,
    + all FEATURE_COLUMNS.
    """
    rng = np.random.default_rng(random_seed)
    random.seed(random_seed)

    rows = []

    # --- Vulnerable samples (reentrancy-style) ---
    vuln_names = [
        "VulnerableVault_v{}.sol".format(i) for i in range(n_vulnerable)
    ]
    for i, name in enumerate(vuln_names):
        # Core reentrancy pattern features
        features = {
            "external_calls_count": int(rng.integers(1, 4)),
            "state_changes_after_call": 1,
            "has_reentrancy_guard": 0,
            "uses_transfer_or_send": int(rng.integers(0, 2)),
            "uses_low_level_call": 1,
            "checks_effects_interactions": 0,
            "recursive_call_depth": int(rng.integers(1, 4)),
            "eth_balance_checks": int(rng.integers(1, 5)),
            "modifier_count": int(rng.integers(0, 3)),
            "function_count": int(rng.integers(2, 8)),
            "payable_function_count": int(rng.integers(1, 4)),
            "require_statements": int(rng.integers(0, 4)),
            "assert_statements": int(rng.integers(0, 2)),
            "emit_events": int(rng.integers(0, 3)),
            "contract_line_count": int(rng.integers(30, 120)),
            "state_variable_count": int(rng.integers(2, 8)),
            "mapping_count": int(rng.integers(1, 4)),
            "timestamp_dependency": int(rng.integers(0, 2)),
            "tx_origin_usage": int(rng.integers(0, 2)),
            "selfdestruct_present": int(rng.integers(0, 2)),
            "delegatecall_present": int(rng.integers(0, 2)),
            "integer_overflow_risk": int(rng.integers(0, 2)),
            "unchecked_return_value": int(rng.integers(0, 2)),
            "access_control_present": int(rng.integers(0, 2)),
            "withdrawal_pattern": 1,
        }
        # Determine specific vulnerability type (add variety)
        if i < 18:
            vtype = "reentrancy"
        elif i < 21:
            features["timestamp_dependency"] = 1
            vtype = "timestamp"
        elif i < 23:
            features["integer_overflow_risk"] = 1
            vtype = "overflow"
        else:
            features["delegatecall_present"] = 1
            vtype = "delegatecall"

        row = {"contract_name": name, "label": 1, "vulnerability_type": vtype}
        row.update(features)
        rows.append(row)

    # --- Secure samples ---
    secure_names = [
        "SecureVault_v{}.sol".format(i) for i in range(n_secure)
    ]
    for i, name in enumerate(secure_names):
        features = {
            "external_calls_count": int(rng.integers(0, 3)),
            "state_changes_after_call": 0,
            "has_reentrancy_guard": int(rng.integers(0, 2)),          # may or may not have guard
            "uses_transfer_or_send": int(rng.integers(0, 2)),
            "uses_low_level_call": int(rng.integers(0, 2)),
            "checks_effects_interactions": 1,
            "recursive_call_depth": int(rng.integers(0, 3)),
            "eth_balance_checks": int(rng.integers(1, 6)),
            "modifier_count": int(rng.integers(1, 4)),
            "function_count": int(rng.integers(2, 10)),
            "payable_function_count": int(rng.integers(0, 3)),
            "require_statements": int(rng.integers(2, 8)),
            "assert_statements": int(rng.integers(0, 3)),
            "emit_events": int(rng.integers(1, 6)),
            "contract_line_count": int(rng.integers(40, 180)),
            "state_variable_count": int(rng.integers(2, 10)),
            "mapping_count": int(rng.integers(1, 5)),
            "timestamp_dependency": 0,
            "tx_origin_usage": 0,
            "selfdestruct_present": 0,
            "delegatecall_present": 0,
            "integer_overflow_risk": 0,
            "unchecked_return_value": 0,
            "access_control_present": int(rng.integers(1, 2)),
            "withdrawal_pattern": int(rng.integers(0, 2)),
        }
        row = {"contract_name": name, "label": 0, "vulnerability_type": "none"}
        row.update(features)
        rows.append(row)

    # --- Edge / borderline cases (5 extra) ---
    edge_cases = [
        # Has guard but also state_changes_after_call (belt + suspenders, still safe)
        {
            "contract_name": "EdgeCase_GuardedWithCall.sol",
            "label": 0,
            "vulnerability_type": "none",
            "external_calls_count": 1,
            "state_changes_after_call": 1,
            "has_reentrancy_guard": 1,
            "uses_transfer_or_send": 0,
            "uses_low_level_call": 1,
            "checks_effects_interactions": 0,
            "recursive_call_depth": 1,
            "eth_balance_checks": 2,
            "modifier_count": 1,
            "function_count": 4,
            "payable_function_count": 1,
            "require_statements": 3,
            "assert_statements": 0,
            "emit_events": 2,
            "contract_line_count": 75,
            "state_variable_count": 4,
            "mapping_count": 2,
            "timestamp_dependency": 0,
            "tx_origin_usage": 0,
            "selfdestruct_present": 0,
            "delegatecall_present": 0,
            "integer_overflow_risk": 0,
            "unchecked_return_value": 0,
            "access_control_present": 1,
            "withdrawal_pattern": 1,
        },
        # Uses transfer (safe) but state changes after
        {
            "contract_name": "EdgeCase_TransferAfterState.sol",
            "label": 0,
            "vulnerability_type": "none",
            "external_calls_count": 1,
            "state_changes_after_call": 1,
            "has_reentrancy_guard": 0,
            "uses_transfer_or_send": 1,
            "uses_low_level_call": 0,
            "checks_effects_interactions": 0,
            "recursive_call_depth": 1,
            "eth_balance_checks": 2,
            "modifier_count": 1,
            "function_count": 3,
            "payable_function_count": 1,
            "require_statements": 2,
            "assert_statements": 0,
            "emit_events": 1,
            "contract_line_count": 55,
            "state_variable_count": 3,
            "mapping_count": 1,
            "timestamp_dependency": 0,
            "tx_origin_usage": 0,
            "selfdestruct_present": 0,
            "delegatecall_present": 0,
            "integer_overflow_risk": 0,
            "unchecked_return_value": 0,
            "access_control_present": 1,
            "withdrawal_pattern": 1,
        },
        # Low-level call but CEI is followed
        {
            "contract_name": "EdgeCase_LowLevelCEI.sol",
            "label": 0,
            "vulnerability_type": "none",
            "external_calls_count": 1,
            "state_changes_after_call": 0,
            "has_reentrancy_guard": 0,
            "uses_transfer_or_send": 0,
            "uses_low_level_call": 1,
            "checks_effects_interactions": 1,
            "recursive_call_depth": 1,
            "eth_balance_checks": 3,
            "modifier_count": 2,
            "function_count": 5,
            "payable_function_count": 2,
            "require_statements": 4,
            "assert_statements": 1,
            "emit_events": 2,
            "contract_line_count": 90,
            "state_variable_count": 5,
            "mapping_count": 2,
            "timestamp_dependency": 0,
            "tx_origin_usage": 0,
            "selfdestruct_present": 0,
            "delegatecall_present": 0,
            "integer_overflow_risk": 0,
            "unchecked_return_value": 0,
            "access_control_present": 1,
            "withdrawal_pattern": 1,
        },
        # Reentrancy pattern + no guard (definite vulnerable)
        {
            "contract_name": "EdgeCase_ObviousReentrant.sol",
            "label": 1,
            "vulnerability_type": "reentrancy",
            "external_calls_count": 2,
            "state_changes_after_call": 1,
            "has_reentrancy_guard": 0,
            "uses_transfer_or_send": 0,
            "uses_low_level_call": 1,
            "checks_effects_interactions": 0,
            "recursive_call_depth": 2,
            "eth_balance_checks": 1,
            "modifier_count": 0,
            "function_count": 3,
            "payable_function_count": 2,
            "require_statements": 1,
            "assert_statements": 0,
            "emit_events": 0,
            "contract_line_count": 45,
            "state_variable_count": 2,
            "mapping_count": 1,
            "timestamp_dependency": 0,
            "tx_origin_usage": 0,
            "selfdestruct_present": 0,
            "delegatecall_present": 0,
            "integer_overflow_risk": 1,
            "unchecked_return_value": 1,
            "access_control_present": 0,
            "withdrawal_pattern": 1,
        },
        # Timestamp dependency borderline
        {
            "contract_name": "EdgeCase_TimestampLottery.sol",
            "label": 1,
            "vulnerability_type": "timestamp",
            "external_calls_count": 0,
            "state_changes_after_call": 0,
            "has_reentrancy_guard": 0,
            "uses_transfer_or_send": 1,
            "uses_low_level_call": 0,
            "checks_effects_interactions": 1,
            "recursive_call_depth": 0,
            "eth_balance_checks": 2,
            "modifier_count": 1,
            "function_count": 4,
            "payable_function_count": 1,
            "require_statements": 2,
            "assert_statements": 0,
            "emit_events": 1,
            "contract_line_count": 60,
            "state_variable_count": 4,
            "mapping_count": 0,
            "timestamp_dependency": 1,
            "tx_origin_usage": 0,
            "selfdestruct_present": 0,
            "delegatecall_present": 0,
            "integer_overflow_risk": 0,
            "unchecked_return_value": 0,
            "access_control_present": 0,
            "withdrawal_pattern": 0,
        },
    ]
    rows.extend(edge_cases)

    df = pd.DataFrame(rows)
    # Ensure column order
    ordered_cols = ["contract_name", "label", "vulnerability_type"] + FEATURE_COLUMNS
    df = df[ordered_cols]
    return df


# ---------------------------------------------------------------------------
# Real contract scanning
# ---------------------------------------------------------------------------

def _scan_sol_files(contracts_dir: str) -> list:
    """Return all .sol file paths under contracts_dir."""
    sol_files = []
    for root, _, files in os.walk(contracts_dir):
        for f in files:
            if f.endswith(".sol"):
                sol_files.append(os.path.join(root, f))
    return sol_files


def build_dataset(
    contracts_dir: str,
    output_path: str,
    random_seed: int = 42,
) -> pd.DataFrame:
    """
    Build a labeled dataset by:
    1. Scanning contracts_dir for .sol files
    2. Extracting features (via project extractor or local fallback)
    3. Labelling each contract
    4. Combining with synthetic dataset
    5. Saving to output_path as CSV

    Returns the combined DataFrame.
    """
    logger.info("Building dataset from contracts in: %s", contracts_dir)

    extract_features = _try_import_extractor()

    real_rows = []
    sol_files = _scan_sol_files(contracts_dir)
    logger.info("Found %d .sol files", len(sol_files))

    for sol_path in sol_files:
        try:
            with open(sol_path, "r", encoding="utf-8", errors="replace") as fh:
                source = fh.read()

            if extract_features is not None:
                try:
                    feat = extract_features(sol_path)
                except Exception:
                    feat = _extract_features_local(source)
            else:
                feat = _extract_features_local(source)

            # Ensure all columns present (fill missing with 0)
            for col in FEATURE_COLUMNS:
                feat.setdefault(col, 0)

            lbl = label_contract(sol_path, feat)
            vtype = _infer_vulnerability_type(os.path.basename(sol_path), feat)

            row = {
                "contract_name": os.path.basename(sol_path),
                "label": lbl,
                "vulnerability_type": vtype,
            }
            row.update({k: feat[k] for k in FEATURE_COLUMNS})
            real_rows.append(row)

        except Exception as exc:
            logger.warning("Skipping %s: %s", sol_path, exc)

    # Combine real + synthetic
    synthetic_df = generate_synthetic_dataset(random_seed=random_seed)

    if real_rows:
        real_df = pd.DataFrame(real_rows)
        ordered_cols = ["contract_name", "label", "vulnerability_type"] + FEATURE_COLUMNS
        real_df = real_df[ordered_cols]
        combined_df = pd.concat([synthetic_df, real_df], ignore_index=True)
        logger.info(
            "Combined dataset: %d synthetic + %d real = %d total samples",
            len(synthetic_df),
            len(real_df),
            len(combined_df),
        )
    else:
        combined_df = synthetic_df
        logger.info("No real contracts found; using synthetic dataset only (%d samples)", len(combined_df))

    # Save
    out_dir = os.path.dirname(output_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    combined_df.to_csv(output_path, index=False)
    logger.info("Dataset saved to: %s", output_path)

    return combined_df


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Build smart-contract vulnerability dataset")
    parser.add_argument(
        "--contracts-dir",
        default=str(_ROOT / "contracts"),
        help="Directory containing .sol files",
    )
    parser.add_argument(
        "--output",
        default=str(_ROOT / "datasets" / "processed" / "dataset.csv"),
        help="Output CSV path",
    )
    args = parser.parse_args()

    df = build_dataset(args.contracts_dir, args.output)
    print(df[["contract_name", "label", "vulnerability_type"]].to_string(index=False))
    print(f"\nTotal: {len(df)} samples  |  Vulnerable: {df['label'].sum()}  |  Secure: {(df['label']==0).sum()}")
