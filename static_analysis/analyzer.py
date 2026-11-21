"""
static_analysis/analyzer.py
----------------------------
Smart contract static analysis module.
Tries to run Slither for best results, falls back to regex-based analysis.
"""

import re
import json
import subprocess
import os
from typing import Optional

# ---------------------------------------------------------------------------
# Slither detector name -> our vulnerability type mapping
# ---------------------------------------------------------------------------
SLITHER_DETECTOR_MAP = {
    "reentrancy-eth":          "reentrancy",
    "reentrancy-no-eth":       "reentrancy",
    "reentrancy-unlimited-gas":"reentrancy",
    "reentrancy-benign":       "reentrancy",
    "reentrancy-events":       "reentrancy",
    "calls-loop":              "denial_of_service",
    "arbitrary-send":          "unprotected_ether_withdrawal",
    "suicidal":                "unprotected_selfdestruct",
    "controlled-delegatecall": "delegatecall_injection",
    "timestamp":               "timestamp_dependency",
    "tx-origin":               "tx_origin_auth",
    "integer-overflow":        "integer_overflow",
    "overflow":                "integer_overflow",
    "underflow":               "integer_overflow",
    "unchecked-lowlevel":      "unchecked_return",
    "unchecked-send":          "unchecked_return",
    "uninitialized-local":     "uninitialized_variable",
    "uninitialized-state":     "uninitialized_variable",
    "shadowing-state":         "shadowing",
    "access-control":          "access_control",
}

SLITHER_SEVERITY_MAP = {
    "High":          "high",
    "Medium":        "medium",
    "Low":           "low",
    "Informational": "informational",
    "Optimization":  "informational",
}

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze_contract(sol_file_path: str) -> dict:
    """
    Main entry point.  Tries Slither first; on failure falls back to regex.

    Returns a *list* of finding dicts (one per detected issue).  If no issues
    are found the list is empty.  The return value itself is a wrapper dict:
        {
            "contract": <filename>,
            "tool":     "slither" | "regex",
            "findings": [ <finding>, ... ]
        }
    Each finding matches the schema documented in the brief.
    """
    if not os.path.isfile(sol_file_path):
        return _error_result(sol_file_path, f"File not found: {sol_file_path}")

    slither_result = run_slither(sol_file_path)
    if slither_result.get("success"):
        return slither_result

    # Fallback
    try:
        with open(sol_file_path, "r", encoding="utf-8", errors="replace") as fh:
            source = fh.read()
    except OSError as exc:
        return _error_result(sol_file_path, str(exc))

    return analyze_with_regex(source, os.path.basename(sol_file_path))


def run_slither(sol_file_path: str) -> dict:
    """
    Attempt to run `slither <file> --json -`.
    Returns a result dict with success=True/False.
    On success the dict also contains 'findings' (list) and 'tool'='slither'.
    """
    filename = os.path.basename(sol_file_path)
    try:
        proc = subprocess.run(
            ["slither", sol_file_path, "--json", "-"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        raw = proc.stdout.strip() or proc.stderr.strip()
        if not raw:
            return {"success": False, "error": "slither produced no output"}

        data = json.loads(raw)
        findings = _parse_slither_output(data, filename, raw)
        return {
            "contract": filename,
            "tool":     "slither",
            "success":  True,
            "findings": findings,
        }

    except FileNotFoundError:
        return {"success": False, "error": "slither not installed"}
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "slither timed out"}
    except json.JSONDecodeError as exc:
        return {"success": False, "error": f"slither JSON parse error: {exc}"}
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "error": str(exc)}


def analyze_with_regex(source_code: str, filename: str) -> dict:
    """
    Pure-regex vulnerability analysis.  No external tools required.
    Returns a result dict with 'findings' list and 'tool'='regex'.
    """
    findings = []
    lines = source_code.splitlines()

    findings.extend(_detect_reentrancy(source_code, lines, filename))
    findings.extend(_detect_unchecked_return(source_code, lines, filename))
    findings.extend(_detect_timestamp_dependency(source_code, lines, filename))
    findings.extend(_detect_tx_origin(source_code, lines, filename))
    findings.extend(_detect_integer_issues(source_code, lines, filename))
    findings.extend(_detect_delegatecall(source_code, lines, filename))
    findings.extend(_detect_selfdestruct(source_code, lines, filename))
    findings.extend(_detect_uninitialized(source_code, lines, filename))

    return {
        "contract": filename,
        "tool":     "regex",
        "success":  True,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Slither output parser
# ---------------------------------------------------------------------------

def _parse_slither_output(data: dict, filename: str, raw: str) -> list:
    findings = []
    results = data.get("results", {})
    detectors = results.get("detectors", [])

    for det in detectors:
        detector_id  = det.get("check", "unknown")
        impact       = det.get("impact", "Informational")
        confidence   = det.get("confidence", "Medium")
        description  = det.get("description", "")

        vuln_type = SLITHER_DETECTOR_MAP.get(detector_id, detector_id.replace("-", "_"))
        severity  = SLITHER_SEVERITY_MAP.get(impact, "informational")
        conf_score = _slither_confidence_to_float(confidence)

        # Source location: first element from first element
        source_location = "unknown:0"
        elements = det.get("elements", [])
        if elements:
            el = elements[0]
            src = el.get("source_mapping", {})
            sl  = src.get("lines", [])
            fn  = el.get("name", "")
            line_no = sl[0] if sl else 0
            source_location = f"{fn}:{line_no}"

        evidence = [e.get("name", str(e)) for e in elements[:5] if isinstance(e, dict)]

        findings.append(_make_finding(
            filename      = filename,
            tool          = "slither",
            vuln_type     = vuln_type,
            severity      = severity,
            confidence    = conf_score,
            source_loc    = source_location,
            description   = description.strip(),
            evidence      = evidence,
            raw_output    = raw[:500],
        ))

    return findings


def _slither_confidence_to_float(confidence: str) -> float:
    mapping = {"High": 0.9, "Medium": 0.65, "Low": 0.4, "Informational": 0.2}
    return mapping.get(confidence, 0.5)


# ---------------------------------------------------------------------------
# Regex detectors
# ---------------------------------------------------------------------------

# Helpers
_RE_FUNC_DEF   = re.compile(r'\bfunction\s+(\w+)\s*\(', re.IGNORECASE)
_RE_EXT_CALL   = re.compile(r'\.call\s*[\({]', re.IGNORECASE)
_RE_CALL_VALUE = re.compile(r'\.call\s*\{[^}]*value\s*:', re.IGNORECASE)
_RE_CALL_VALUE2= re.compile(r'\.call\.value\s*\(', re.IGNORECASE)
_RE_SEND       = re.compile(r'\.(send|transfer)\s*\(', re.IGNORECASE)
_RE_DELEGATE   = re.compile(r'\.delegatecall\s*[\({]', re.IGNORECASE)
_RE_STATIC     = re.compile(r'\.staticcall\s*[\({]', re.IGNORECASE)
_RE_NONREENT   = re.compile(r'\bnonReentrant\b')
_RE_REENT_GUARD= re.compile(r'\bReentrancyGuard\b')
_RE_STATE_UPD  = re.compile(r'\bbalances?\s*\[.*?\]\s*[\-+]?=(?!=)', re.IGNORECASE)
_RE_WITHDRAW   = re.compile(r'\bwithdraw\b', re.IGNORECASE)
_RE_TIMESTAMP  = re.compile(r'\bblock\.timestamp\b')
_RE_BLOCK_NUM  = re.compile(r'\bblock\.number\b')
_RE_TX_ORIGIN  = re.compile(r'\btx\.origin\b')
_RE_SELFDEST   = re.compile(r'\bselfdestruct\s*\(|\bsuicide\s*\(', re.IGNORECASE)
_RE_UNCHECKED  = re.compile(r'\(bool\s+\w+\s*,\s*\)\s*=\s*.*?\.call', re.IGNORECASE)
_RE_SAFEMATH   = re.compile(r'\bSafeMath\b|\busing\s+SafeMath\b')
_RE_PRAGMA     = re.compile(r'pragma\s+solidity\s+([^;]+);', re.IGNORECASE)
_RE_MAPPING    = re.compile(r'\bmapping\s*\(', re.IGNORECASE)


def _detect_reentrancy(source: str, lines: list, filename: str) -> list:
    findings = []
    has_guard = bool(_RE_NONREENT.search(source) or _RE_REENT_GUARD.search(source))

    # Walk function bodies looking for CEI violations
    func_blocks = _extract_function_blocks(source)
    for func_name, body, start_line in func_blocks:
        body_lines = body.splitlines()

        has_ext_call   = bool(_RE_EXT_CALL.search(body) or _RE_CALL_VALUE.search(body) or _RE_CALL_VALUE2.search(body))
        has_state_upd  = bool(_RE_STATE_UPD.search(body))
        is_withdraw    = bool(_RE_WITHDRAW.search(func_name))

        if not has_ext_call:
            continue

        # Detect state update AFTER external call (CEI violation)
        call_pos       = None
        state_upd_pos  = None
        for i, bl in enumerate(body_lines):
            if _RE_EXT_CALL.search(bl) or _RE_CALL_VALUE.search(bl) or _RE_CALL_VALUE2.search(bl):
                if call_pos is None:
                    call_pos = i
            if _RE_STATE_UPD.search(bl):
                state_upd_pos = i

        cei_violated = (call_pos is not None and state_upd_pos is not None and state_upd_pos > call_pos)

        if cei_violated and not has_guard:
            evidence = [
                "external call before state update",
                f"function: {func_name}",
            ]
            if is_withdraw:
                evidence.append("withdraw-like function detected")

            findings.append(_make_finding(
                filename    = filename,
                tool        = "regex",
                vuln_type   = "reentrancy",
                severity    = "high",
                confidence  = 0.75,
                source_loc  = f"{func_name}:{start_line + (call_pos or 0)}",
                description = (
                    f"Function '{func_name}' makes an external call before updating state variables. "
                    "This pattern is susceptible to reentrancy attacks (CEI violation)."
                ),
                evidence    = evidence,
                raw_output  = body[:300],
            ))
        elif has_ext_call and not has_guard and not has_state_upd and is_withdraw:
            # Has external call in withdraw-like fn without guard, possibly dangerous
            findings.append(_make_finding(
                filename    = filename,
                tool        = "regex",
                vuln_type   = "reentrancy",
                severity    = "medium",
                confidence  = 0.50,
                source_loc  = f"{func_name}:{start_line}",
                description = (
                    f"Function '{func_name}' makes an external ETH call without a reentrancy guard. "
                    "Consider adding nonReentrant modifier."
                ),
                evidence    = ["external call in withdraw-like function", "no reentrancy guard"],
                raw_output  = body[:300],
            ))

    return findings


def _detect_unchecked_return(source: str, lines: list, filename: str) -> list:
    findings = []
    # Pattern: low-level call result not checked
    # e.g.  addr.call{value: x}("") without checking bool
    for i, line in enumerate(lines, 1):
        # call without capturing return
        if re.search(r'\.call\s*[\({]', line) and not re.search(r'\(bool\s', line):
            # check surrounding lines for bool capture
            context = "\n".join(lines[max(0, i-3):i+2])
            if not re.search(r'\(bool\s', context):
                findings.append(_make_finding(
                    filename    = filename,
                    tool        = "regex",
                    vuln_type   = "unchecked_return",
                    severity    = "medium",
                    confidence  = 0.60,
                    source_loc  = f"line:{i}",
                    description = "Return value of low-level call() not checked. Failed calls are silently ignored.",
                    evidence    = [line.strip()[:120]],
                    raw_output  = line.strip(),
                ))
    return findings


def _detect_timestamp_dependency(source: str, lines: list, filename: str) -> list:
    findings = []
    for i, line in enumerate(lines, 1):
        if _RE_TIMESTAMP.search(line):
            # Only flag if inside conditional or assignment used for logic
            if re.search(r'\bif\b|\bmodulo\b|%|==|<=|>=|<|>|\brequire\b', line):
                findings.append(_make_finding(
                    filename    = filename,
                    tool        = "regex",
                    vuln_type   = "timestamp_dependency",
                    severity    = "low",
                    confidence  = 0.70,
                    source_loc  = f"line:{i}",
                    description = "block.timestamp used in conditional logic. Miners can manipulate timestamps by ~15 seconds.",
                    evidence    = [line.strip()[:120]],
                    raw_output  = line.strip(),
                ))
    return findings


def _detect_tx_origin(source: str, lines: list, filename: str) -> list:
    findings = []
    for i, line in enumerate(lines, 1):
        if _RE_TX_ORIGIN.search(line) and re.search(r'\brequire\b|\bif\b', line):
            findings.append(_make_finding(
                filename    = filename,
                tool        = "regex",
                vuln_type   = "tx_origin_auth",
                severity    = "medium",
                confidence  = 0.80,
                source_loc  = f"line:{i}",
                description = "tx.origin used for authentication. Use msg.sender instead to prevent phishing attacks.",
                evidence    = [line.strip()[:120]],
                raw_output  = line.strip(),
            ))
    return findings


def _detect_integer_issues(source: str, lines: list, filename: str) -> list:
    findings = []
    # Only relevant for Solidity < 0.8.0 (which lacks built-in overflow checks)
    pragma_match = _RE_PRAGMA.search(source)
    if pragma_match:
        ver = pragma_match.group(1).strip()
        # Very rough check: if version specifier contains 0.6 or 0.7, flag
        if any(v in ver for v in ("0.4", "0.5", "0.6", "0.7")):
            has_safemath = bool(_RE_SAFEMATH.search(source))
            if not has_safemath:
                findings.append(_make_finding(
                    filename    = filename,
                    tool        = "regex",
                    vuln_type   = "integer_overflow",
                    severity    = "high",
                    confidence  = 0.65,
                    source_loc  = f"pragma:{pragma_match.group(1).strip()}",
                    description = (
                        f"Contract uses Solidity {ver} without SafeMath. "
                        "Arithmetic operations may overflow/underflow."
                    ),
                    evidence    = [f"pragma solidity {ver}", "SafeMath not detected"],
                    raw_output  = pragma_match.group(0),
                ))
    return findings


def _detect_delegatecall(source: str, lines: list, filename: str) -> list:
    findings = []
    for i, line in enumerate(lines, 1):
        if _RE_DELEGATE.search(line):
            # Check if the target address is user-controlled (calldata/param variable)
            evidence = [line.strip()[:120]]
            severity = "high" if re.search(r'\b(msg\.data|_addr|addr|target|impl)\b', line) else "medium"
            findings.append(_make_finding(
                filename    = filename,
                tool        = "regex",
                vuln_type   = "delegatecall_injection",
                severity    = severity,
                confidence  = 0.70,
                source_loc  = f"line:{i}",
                description = "delegatecall detected. If the target address is user-controlled, arbitrary code execution is possible.",
                evidence    = evidence,
                raw_output  = line.strip(),
            ))
    return findings


def _detect_selfdestruct(source: str, lines: list, filename: str) -> list:
    findings = []
    for i, line in enumerate(lines, 1):
        if _RE_SELFDEST.search(line):
            findings.append(_make_finding(
                filename    = filename,
                tool        = "regex",
                vuln_type   = "unprotected_selfdestruct",
                severity    = "high",
                confidence  = 0.75,
                source_loc  = f"line:{i}",
                description = "selfdestruct() found. Ensure it is properly access-controlled.",
                evidence    = [line.strip()[:120]],
                raw_output  = line.strip(),
            ))
    return findings


def _detect_uninitialized(source: str, lines: list, filename: str) -> list:
    findings = []
    # Look for address variables that are set in constructor but potentially never checked
    # Heuristic: address public owner; without constructor initialization
    if re.search(r'\baddress\s+(public\s+)?owner\b', source):
        if not re.search(r'owner\s*=\s*msg\.sender', source):
            findings.append(_make_finding(
                filename    = filename,
                tool        = "regex",
                vuln_type   = "uninitialized_variable",
                severity    = "medium",
                confidence  = 0.50,
                source_loc  = "contract:owner",
                description = "owner address declared but msg.sender assignment not found. Owner may be uninitialized.",
                evidence    = ["address owner declared", "no owner = msg.sender found"],
                raw_output  = "",
            ))
    return findings


# ---------------------------------------------------------------------------
# Helper: extract function bodies with start line numbers
# ---------------------------------------------------------------------------

def _extract_function_blocks(source: str):
    """
    Generator that yields (function_name, body_text, start_line_number).
    Uses brace matching - no AST required.
    """
    lines = source.splitlines()
    i = 0
    while i < len(lines):
        m = _RE_FUNC_DEF.search(lines[i])
        if m:
            func_name  = m.group(1)
            start_line = i + 1  # 1-indexed
            # Find opening brace
            brace_start = None
            search_from = i
            for j in range(search_from, min(search_from + 10, len(lines))):
                if '{' in lines[j]:
                    brace_start = j
                    break
            if brace_start is None:
                i += 1
                continue
            # Match braces
            depth   = 0
            body_lines = []
            for k in range(brace_start, len(lines)):
                depth += lines[k].count('{') - lines[k].count('}')
                body_lines.append(lines[k])
                if depth <= 0:
                    break
            yield func_name, "\n".join(body_lines), start_line
            i = brace_start + len(body_lines)
        else:
            i += 1


# ---------------------------------------------------------------------------
# Shared factory
# ---------------------------------------------------------------------------

def _make_finding(
    filename: str,
    tool: str,
    vuln_type: str,
    severity: str,
    confidence: float,
    source_loc: str,
    description: str,
    evidence: list,
    raw_output: str,
) -> dict:
    return {
        "contract":          filename,
        "tool":              tool,
        "vulnerability_type": vuln_type,
        "severity":          severity,
        "confidence":        round(float(confidence), 4),
        "source_location":   source_loc,
        "description":       description,
        "evidence":          evidence,
        "raw_output":        raw_output,
    }


def _error_result(sol_file_path: str, error_msg: str) -> dict:
    return {
        "contract": os.path.basename(sol_file_path),
        "tool":     "none",
        "success":  False,
        "error":    error_msg,
        "findings": [],
    }


# ---------------------------------------------------------------------------
# CLI helper
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python analyzer.py <contract.sol>")
        sys.exit(1)
    result = analyze_contract(sys.argv[1])
    print(json.dumps(result, indent=2))
