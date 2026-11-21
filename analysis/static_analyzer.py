"""
analysis/static_analyzer.py
---------------------------
Static analysis adapter matching research interface and test specifications.
Wraps static_analysis/analyzer.py and feature_extraction/extractor.py.
"""

import os
from typing import Dict, Any

from feature_extraction.extractor import extract_features as _extract_features
from static_analysis.analyzer import analyze_contract as _base_analyze_contract


def extract_features(contract_path: str) -> Dict[str, Any]:
    """Extract syntactic and semantic feature dictionary from contract file."""
    return _extract_features(contract_path)


def analyze_contract(contract_path: str) -> Dict[str, Any]:
    """
    Run static analysis on contract.
    Returns dictionary with required keys:
    contract_path, vulnerability_type, is_vulnerable, severity, confidence, details
    """
    if not os.path.exists(contract_path):
        raise FileNotFoundError(f"Contract file not found: {contract_path}")

    base_result = _base_analyze_contract(contract_path)
    features = extract_features(contract_path)

    # Check findings or reentrancy heuristic
    is_vulnerable = False
    vuln_type = None
    severity = "none"
    confidence = 0.5
    details = []

    # If state update occurs after external call and no reentrancy guard, it's reentrancy
    if features.get("state_update_after_external_call") == 1 and features.get("reentrancy_guard_present") == 0:
        is_vulnerable = True
        vuln_type = "reentrancy"
        severity = "high"
        confidence = 0.88
        details.append("External ETH call occurs prior to internal state update (Checks-Effects-Interactions violation).")
        details.append("No ReentrancyGuard mutex detected.")
    elif features.get("reentrancy_guard_present") == 1 or features.get("state_update_after_external_call") == 0:
        is_vulnerable = False
        vuln_type = None
        severity = "none"
        confidence = 0.95
        details.append("Contract adheres to Checks-Effects-Interactions or uses ReentrancyGuard.")
    elif base_result.get("findings"):
        top = base_result["findings"][0]
        vuln_type = top.get("vulnerability_type", "reentrancy")
        severity = top.get("severity", "medium")
        confidence = top.get("confidence", 0.75)
        is_vulnerable = severity in ("high", "medium")
        details = [f.get("description", "") for f in base_result["findings"]]
    else:
        is_vulnerable = False
        vuln_type = None
        severity = "none"
        confidence = 0.90
        details.append("No critical vulnerabilities detected by static scanner.")

    return {
        "contract_path": contract_path,
        "contract": os.path.basename(contract_path),
        "vulnerability_type": vuln_type,
        "is_vulnerable": is_vulnerable,
        "severity": severity,
        "confidence": confidence,
        "details": details,
        "features": features,
    }
