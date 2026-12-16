"""
feature_extraction/extractor.py
-------------------------------
Feature extraction module for Solidity smart contracts.
Extracts AST-like and regex-based syntactic/semantic features for ML models
and vulnerability heuristic classification.
"""

import os
import re
from typing import Dict, Any, Union, List, Tuple


def _extract_function_bodies(src: str) -> List[Tuple[str, str]]:
    """Extract (function_name, body_source) pairs using balanced brace parsing."""
    functions = []
    pos = 0
    while True:
        match = re.search(r"\bfunction\s+([A-Za-z0-9_]*)\s*\([^)]*\)[^{]*\{", src[pos:])
        if not match:
            break
        func_name = match.group(1) or "anonymous"
        start_brace = pos + match.end() - 1
        depth = 0
        end_brace = start_brace
        for i in range(start_brace, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    end_brace = i
                    break
        body = src[start_brace + 1 : end_brace]
        functions.append((func_name, body))
        pos = end_brace + 1
    return functions


def _extract_function_definitions(src: str) -> List[Tuple[str, str, str]]:
    """Extract (name, header, body) triples, header carrying visibility and modifiers."""
    definitions = []
    pattern = re.compile(r"\bfunction\s+([A-Za-z0-9_]*)\s*\([^)]*\)[^{;]*\{")
    for match in pattern.finditer(src):
        start_brace = match.end() - 1
        depth = 0
        end_brace = start_brace
        for i in range(start_brace, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    end_brace = i
                    break
        definitions.append((match.group(1) or "anonymous", match.group(0), src[start_brace + 1:end_brace]))
    return definitions


def _strip_comments_and_strings(source: str) -> str:
    """Blank comments and string literals, keeping offsets and line breaks intact.

    Feature regexes must only see code: Solidity prose such as "reentrancy is now
    harmless" or a revert message like "transfer failed" otherwise sets flags such
    as timestamp_dependency or transfer_or_send_used.
    """
    out = list(source)
    i, n = 0, len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out[i] = " "
                i += 1
        elif ch == "/" and nxt == "*":
            out[i] = out[i + 1] = " "
            i += 2
            while i < n and not (source[i] == "*" and i + 1 < n and source[i + 1] == "/"):
                if source[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
                if i + 1 < n:
                    out[i + 1] = " "
                i += 2
        elif ch in "\"'":
            quote = ch
            out[i] = " "
            i += 1
            while i < n:
                current = source[i]
                if current == "\\":
                    out[i] = " "
                    if i + 1 < n:
                        out[i + 1] = " "
                    i += 2
                    continue
                if current == quote:
                    out[i] = " "
                    i += 1
                    break
                if current != "\n":
                    out[i] = " "
                i += 1
        else:
            i += 1
    return "".join(out)


def extract_features_from_source(source_code: str) -> Dict[str, Union[int, float]]:
    """
    Extract comprehensive numerical feature dictionary from Solidity source code.
    Includes both the research prompt specification and ML training features.
    """
    raw_source = source_code
    src = _strip_comments_and_strings(source_code)
    lines = [line.strip() for line in raw_source.splitlines()
             if line.strip() and not line.strip().startswith("//")]
    loc = len(lines)

    # Contract definition
    contract_matches = re.findall(r"\b(contract|library|interface)\s+([A-Za-z0-9_]+)", src)
    number_of_contracts = len(contract_matches) if contract_matches else 1

    # Extract function bodies with balanced braces
    functions = _extract_function_bodies(src)
    function_count = len(functions) if functions else len(re.findall(r"\bfunction\s+", src))
    number_of_functions = function_count

    # State variables (heuristic: lines inside contract with types)
    state_var_pattern = r"\b(uint\d*|int\d*|address|bool|string|bytes\d*|mapping)\b(?:\s+(?:public|private|internal|constant|immutable))*\s+([A-Za-z0-9_]+)\s*(?:=|[;])"
    state_vars = len(re.findall(state_var_pattern, src))
    mapping_count = len(re.findall(r"\bmapping\s*\(", src))

    # Modifiers
    modifier_matches = re.findall(r"\bmodifier\s+([A-Za-z0-9_]+)", src)
    modifier_count = len(modifier_matches)
    number_of_modifiers = modifier_count

    # Payable functions & fallbacks
    payable_count = len(re.findall(r"\bpayable\b", src))
    has_receive = 1 if re.search(r"\breceive\s*\(\s*\)\s*external\s*payable", src) else 0
    has_fallback = 1 if re.search(r"\bfallback\s*\(\s*\)\s*external", src) else 0

    # External & low-level calls
    low_level_calls = len(re.findall(r"\.(call|delegatecall|staticcall)\s*[({]", src))
    call_value_ops = len(re.findall(r"\.call\s*\{[^}]*value\s*:", src)) + len(re.findall(r"\.call\.value\s*\(", src))
    transfer_send_ops = len(re.findall(r"\.(transfer|send)\s*\(", src))
    ext_calls = low_level_calls + transfer_send_ops + len(re.findall(r"\b[A-Za-z0-9_]+\.[A-Za-z0-9_]+\s*\(", src))

    # Withdraw function
    has_withdraw = 1 if re.search(r"\bfunction\s+(withdraw|payout|claim|drain|refund)", src, re.IGNORECASE) else 0

    # Checks-Effects-Interactions (CEI) & state update after external call
    state_update_after_call = 0
    checks_before = 0

    for name, body in functions:
        call_pos = body.find(".call")
        if call_pos != -1:
            after_call = body[call_pos:]
            before_call = body[:call_pos]
            if re.search(r"\b\w+(\[\w+(\.\w+)?\])?\s*[-+]?=", after_call):
                state_update_after_call = 1
            if "require(" in before_call or "assert(" in before_call or "if (" in before_call:
                checks_before = 1

    # Reentrancy guard
    guard_present = 1 if re.search(r"\b(nonReentrant|ReentrancyGuard|_locked|_status)\b", src) else 0

    require_stmts = len(re.findall(r"\brequire\s*\(", src))
    assert_stmts = len(re.findall(r"\bassert\s*\(", src))

    # Cyclomatic complexity
    branches = len(re.findall(r"\b(if|for|while|require|assert)\b|&&|\|\||\?", src))
    cyclomatic_complexity = float(branches + 1)

    # Secondary vulnerabilities & patterns
    timestamp_dep = 1 if re.search(r"\b(block\.timestamp|now)\b", src) else 0
    tx_origin = 1 if re.search(r"\btx\.origin\b", src) else 0
    selfdestruct = 1 if re.search(r"\b(selfdestruct|suicide)\b", src) else 0
    delegatecall = 1 if re.search(r"\.delegatecall\s*[({]", src) else 0
    overflow_risk = 1 if re.search(r"\bpragma\s+solidity\s*[\^<>=]*\s*0\.[4-7]\.", src) else 0
    unchecked_ret = 1 if (low_level_calls > 0 and not re.search(r"\(bool\s+[A-Za-z0-9_]+,\s*\)\s*=", src)) else 0
    access_control = 1 if re.search(r"\b(onlyOwner|onlyAdmin|msg\.sender\s*==\s*owner)\b", src) else 0
    events = len(re.findall(r"\bemit\s+[A-Za-z0-9_]+", src))

    cei_flag = 1 if (state_update_after_call == 0) else 0

    # Semantic vulnerability-pattern features. These target constructs that the
    # aggregate counters above cannot see, such as a checked or unchecked
    # arithmetic block, a commit-reveal scheme, or an unguarded external setter.
    unchecked_block = 1 if re.search(r"\bunchecked\s*\{", src) else 0
    safe_math = 1 if re.search(r"\b(SafeMath|SafeERC20)\b", src) else 0
    inverted_access = 1 if re.search(r"require\s*\([^;]*(msg\.sender|tx\.origin)\s*!=", src) else 0
    tx_origin_auth = 1 if (tx_origin and re.search(r"\b(require|assert|if)\s*\([^;]*tx\.origin", src)) else 0
    assembly_present = 1 if re.search(r"\bassembly\s*\{", src) else 0
    calldata_parse = 1 if re.search(r"calldataload|abi\.decode|shr\s*\(", src) else 0
    block_randomness = 1 if (
        re.search(r"blockhash\s*\(", src)
        or re.search(r"(keccak256|sha256)\s*\([^;)]*block\.(timestamp|number|difficulty|prevrandao|coinbase)", src)
        or re.search(r"block\.(timestamp|number|difficulty|prevrandao|coinbase)[^;\n]*%", src)
        or re.search(r"%[^;\n]*block\.(timestamp|number|difficulty|prevrandao|coinbase)", src)
    ) else 0
    commit_reveal = 1 if (
        re.search(r"\bcommit", src, re.IGNORECASE)
        and re.search(r"(keccak256|abi\.encode)", src)
    ) else 0
    guarded_subtraction = 0
    payment_loop = 0
    unprotected_state_write = 0
    declaration = re.compile(r"\b(uint\d*|int\d*|address|bool|string|bytes\d*|mapping)\b[^;=()]*=")
    assignment = re.compile(r"(?<![=!<>+*/-])\b[A-Za-z_]\w*(\[[^\]]*\])?\s*(?:[-+*/]?=)\s*(?!=)")
    for _name, header, body in _extract_function_definitions(src):
        if "-=" in body and re.search(r"require\s*\([^;]*>=", body):
            guarded_subtraction = 1
        if re.search(r"\b(for|while)\b", body) and re.search(r"\.(call|transfer|send)\s*[({]", body):
            payment_loop = 1
        external_public = re.search(r"\b(external|public)\b", header) is not None
        has_modifier_guard = re.search(r"\bonly[A-Za-z0-9_]*", header) is not None
        unguarded = not re.search(r"\b(require|assert|revert|msg\.sender|_msgSender)\b", body)
        writes_state = assignment.search(body) is not None and declaration.search(body) is None
        if external_public and not has_modifier_guard and unguarded and writes_state:
            unprotected_state_write = 1

    return {
        # Research specification feature set
        "number_of_functions": number_of_functions,
        "number_of_external_calls": ext_calls,
        "number_of_call_value_operations": call_value_ops,
        "number_of_state_variables": state_vars,
        "number_of_mappings": mapping_count,
        "number_of_payable_functions": payable_count,
        "number_of_low_level_calls": low_level_calls,
        "state_update_after_external_call": state_update_after_call,
        "checks_before_external_call": checks_before,
        "reentrancy_guard_present": guard_present,
        "cyclomatic_complexity": cyclomatic_complexity,
        "number_of_contracts": number_of_contracts,
        "number_of_modifiers": number_of_modifiers,
        "has_payable_fallback": has_fallback,
        "has_receive_function": has_receive,
        "withdrawal_pattern_detected": has_withdraw,
        "require_before_external_call": checks_before,
        "transfer_or_send_used": 1 if transfer_send_ops > 0 else 0,
        "delegate_call_present": delegatecall,
        "timestamp_dependency": timestamp_dep,

        # Test suite & ML training feature set
        "external_calls_count": ext_calls,
        "state_changes_after_call": state_update_after_call,
        "has_reentrancy_guard": guard_present,
        "uses_transfer_or_send": 1 if transfer_send_ops > 0 else 0,
        "uses_low_level_call": 1 if low_level_calls > 0 else 0,
        "checks_effects_interactions": cei_flag,
        "recursive_call_depth": 0,
        "eth_balance_checks": 1 if "balance" in src else 0,
        "modifier_count": modifier_count,
        "function_count": function_count,
        "payable_function_count": payable_count,
        "require_statements": require_stmts,
        "assert_statements": assert_stmts,
        "emit_events": events,
        "contract_line_count": loc,
        "state_variable_count": state_vars,
        "mapping_count": mapping_count,
        "tx_origin_usage": tx_origin,
        "selfdestruct_present": selfdestruct,
        "delegatecall_present": delegatecall,
        "integer_overflow_risk": overflow_risk,
        "unchecked_return_value": unchecked_ret,
        "access_control_present": access_control,
        "withdrawal_pattern": has_withdraw,

        # Specific alias keys tested in unit tests
        "external_call_present": 1 if (ext_calls > 0 or low_level_calls > 0) else 0,
        "has_withdraw_function": has_withdraw,
        "has_modifier": 1 if modifier_count > 0 else 0,
        "loc": loc,

        # Semantic vulnerability-pattern features
        "unchecked_block_present": unchecked_block,
        "safe_math_used": safe_math,
        "inverted_access_check": inverted_access,
        "tx_origin_auth": tx_origin_auth,
        "assembly_present": assembly_present,
        "calldata_address_parse": calldata_parse,
        "block_randomness": block_randomness,
        "commit_reveal_present": commit_reveal,
        "guarded_subtraction": guarded_subtraction,
        "payment_loop": payment_loop,
        "unprotected_state_write": unprotected_state_write,
    }


MODEL_FEATURE_KEYS = (
    # Structure and size
    "loc",
    "function_count",
    "external_calls_count",
    "number_of_call_value_operations",
    "number_of_state_variables",
    "number_of_mappings",
    "number_of_payable_functions",
    "number_of_low_level_calls",
    "number_of_contracts",
    "number_of_modifiers",
    "cyclomatic_complexity",
    "require_statements",
    "assert_statements",
    "emit_events",
    "has_payable_fallback",
    "has_receive_function",
    # Interaction and control flow
    "state_update_after_external_call",
    "checks_before_external_call",
    "reentrancy_guard_present",
    "has_withdraw_function",
    "transfer_or_send_used",
    "delegatecall_present",
    "external_call_present",
    "checks_effects_interactions",
    "eth_balance_checks",
    "payment_loop",
    # Vulnerability-pattern signals
    "timestamp_dependency",
    "tx_origin_usage",
    "tx_origin_auth",
    "selfdestruct_present",
    "integer_overflow_risk",
    "unchecked_return_value",
    "access_control_present",
    "inverted_access_check",
    "unprotected_state_write",
    "unchecked_block_present",
    "safe_math_used",
    "guarded_subtraction",
    "assembly_present",
    "calldata_address_parse",
    "block_randomness",
    "commit_reveal_present",
)


def extract_features(sol_file_path: str) -> Dict[str, Union[int, float]]:
    """Extract features from a Solidity source file."""
    if not os.path.isfile(sol_file_path):
        raise FileNotFoundError(f"Solidity file not found: {sol_file_path}")

    with open(sol_file_path, "r", encoding="utf-8", errors="replace") as fh:
        source_code = fh.read()

    return extract_features_from_source(source_code)
