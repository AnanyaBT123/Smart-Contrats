"""Rule-based vulnerability detection and category tagging.

The statistical model answers "is this contract vulnerable?" from corpus-wide
patterns, but it cannot see a single missing guard. These rules encode the
public vulnerability-class definitions (SWC-101, 104, 105/106, 107, 112, 113,
114, 116, 120, 128) against the source text, so a new contract gets an explicit
category tag with the evidence that produced it.

Each rule returns a confidence in [0, 1] and human-readable evidence. Rules are
deliberately conservative on the secure side: a construct that is present in
both a vulnerable and a guarded contract (for example a low-level call whose
return value *is* checked) must not fire.
"""

from __future__ import annotations

import re
from typing import Dict, List

from feature_extraction.extractor import _extract_function_definitions

_PRAGMA = re.compile(r"pragma\s+solidity\s+([^;]+);", re.IGNORECASE)
_CALL = re.compile(r"\.(?:call|send|transfer|delegatecall)\s*(?:\{[^}]*\})?\s*[({]")
_LOW_LEVEL = re.compile(r"\.(?:call|delegatecall|send)\s*(?:\{[^}]*\})?\s*[({]")
_CHECKED_CALL = re.compile(r"\(\s*bool\b[^)]*\)\s*=\s*[^;]*\.(?:call|delegatecall|send)\s*(?:\{[^}]*\})?\s*[({]"
                           r"|\b(?:require|assert|if)\s*\([^;]*\.(?:call|delegatecall|send)\s*(?:\{[^}]*\})?\s*[({]")
_STATE_WRITE = re.compile(r"(?<![=!<>+*/-])\b[A-Za-z_]\w*(?:\[[^\]]*\])?\s*(?:[-+*/]?=)\s*(?!=)")
_DECLARATION = re.compile(r"\b(?:uint\d*|int\d*|address|bool|string|bytes\d*|mapping)\b[^;=()]*=")
_PRIVILEGED_WRITE = re.compile(r"\b(?:owner|admin|admins|role|roles|authority|governor|operator)\w*"
                               r"(?:\s*\[[^\]]*\])?\s*(?:[-+*/]?=)")
_AUTH = re.compile(r"\b(require|assert|if)\s*\([^;]*msg\.sender|\bonly[A-Za-z0-9_]*")
_VALUE_MOVE = re.compile(r"\.(?:call|send|transfer)\s*(?:\{[^}]*\})?\s*[({]")
_CONTRACT_BALANCE = re.compile(r"address\s*\(\s*this\s*\)\s*\.balance")
_BLOCK_TIME = re.compile(r"block\.(?:timestamp|number)")
_LOOP = re.compile(r"\b(for|while)\s*\(")
_DYNAMIC_BOUND = re.compile(r"<(?:=)?\s*[A-Za-z_][\w.]*\.length\b")
_BOUND_GUARD = re.compile(r"require\s*\([^;]*\b(?:count|amount|length|batchSize\w*)\b\s*<=")


def _pragma_ge_08(source: str) -> bool:
    match = _PRAGMA.search(source)
    if not match:
        return False
    version = re.search(r"(\d+)\.(\d+)", match.group(1))
    if not version:
        return False
    return (int(version.group(1)), int(version.group(2))) >= (0, 8)


def _finding(category: str, confidence: float, evidence: str) -> Dict:
    return {"category": category, "confidence": round(min(confidence, 1.0), 2), "evidence": evidence}


def _auth_guard(header: str, body: str) -> bool:
    return bool(re.search(r"\bonly[A-Za-z0-9_]*", header)
                or re.search(r"\bmsg\.sender\b", body)
                or re.search(r"\b_msgSender\s*\(", body))


def _detect_access_control(source: str, functions) -> List[Dict]:
    findings = []
    if re.search(r"require\s*\([^;]*(?:msg\.sender|tx\.origin)\s*!=", source):
        findings.append(_finding("access_control", 0.95,
                                 "authorization check uses an inverted comparison"))
    if re.search(r"\b(require|if)\s*\([^;]*tx\.origin", source):
        findings.append(_finding("access_control", 0.9,
                                 "authorization relies on tx.origin, which is phishable"))
    for name, header, body in functions:
        if not re.search(r"\b(external|public)\b", header) or _auth_guard(header, body):
            continue
        if _PRIVILEGED_WRITE.search(body):
            findings.append(_finding("access_control", 0.9,
                                     f"`{name}` rewrites a privileged account setting without an authorization guard"))
        elif _CONTRACT_BALANCE.search(body) and _VALUE_MOVE.search(body):
            findings.append(_finding("access_control", 0.9,
                                     f"`{name}` moves the contract balance without an authorization guard"))
        elif _VALUE_MOVE.search(body) or (_STATE_WRITE.search(body) is not None
                                          and _DECLARATION.search(body) is None):
            findings.append(_finding("access_control", 0.55,
                                     f"`{name}` is externally callable and changes state without an authorization guard"))
    if re.search(r"\baddress\s+(?:public\s+)?(?:\w+\s*=\s*)?owner\b", source) \
            and not re.search(r"\bowner\s*=\s*msg\.sender", source):
        findings.append(_finding("access_control", 0.5,
                                 "owner state variable is declared but never initialized"))
    return findings


def _detect_reentrancy(source: str, functions) -> List[Dict]:
    if re.search(r"\b(?:nonReentrant|ReentrancyGuard)\b", source):
        return []
    for name, _header, body in functions:
        call = _CALL.search(body)
        if not call:
            continue
        remainder = body[call.end():]
        if re.search(r"\b[A-Za-z_]\w*(?:\[[^\]]*\])?\s*[-+]=", remainder):
            return [_finding("reentrancy", 0.85,
                             f"`{name}` updates a balance after an external call without a reentrancy guard")]
        if _STATE_WRITE.search(remainder) and _DECLARATION.search(remainder) is None:
            return [_finding("reentrancy", 0.65,
                             f"`{name}` writes state after an external call, violating checks-effects-interactions")]
    return []


def _detect_arithmetic(source: str, functions) -> List[Dict]:
    if _pragma_ge_08(source):
        if re.search(r"\bunchecked\s*\{", source):
            return [_finding("arithmetic", 0.9,
                             "arithmetic executes in an unchecked block on a 0.8+ compiler")]
        return []
    if re.search(r"\b(SafeMath|SafeERC20)\b", source):
        return []
    if re.search(r"[A-Za-z0-9_\)\]]\s*[-+*]\s*[A-Za-z0-9_(]", source):
        return [_finding("arithmetic", 0.7,
                         "arithmetic on a pre-0.8 compiler without SafeMath")]
    return []


def _detect_unchecked_low_level(source: str, functions) -> List[Dict]:
    findings = []
    for name, _header, body in functions:
        if not _LOW_LEVEL.search(body) or _CHECKED_CALL.search(body):
            continue
        findings.append(_finding("unchecked_low_level_calls", 0.9,
                                 f"`{name}` ignores the success flag of a low-level call"))
    if re.search(r"returns\s*\(\s*bool\s*\)", source) \
            and re.search(r"(?<!require\()\b\w+\s*\.\s*transfer\s*\(", source) \
            and not re.search(r"(?:require|assert|if)\s*\([^;]*\.transfer\s*\(|bool\s+\w+\s*=\s*[^;]*\.transfer\s*\(", source):
        findings.append(_finding("unchecked_low_level_calls", 0.8,
                                 "an ERC20 transfer returns a success flag that is never checked"))
    if not findings and _LOW_LEVEL.search(source) and not _CHECKED_CALL.search(source):
        findings.append(_finding("unchecked_low_level_calls", 0.8,
                                 "a low-level call result is never checked"))
    return findings


def _detect_time_manipulation(source: str, functions) -> List[Dict]:
    for _name, _header, body in functions:
        if re.search(r"block\.timestamp\s*(?:==|<=|>=|<|>|%)|[<>=]+\s*block\.timestamp", body) \
                or re.search(r"block\.timestamp[^;\n]*[-+*/%]|[-+*/%][^;\n]*block\.timestamp", body):
            return [_finding("time_manipulation", 0.7,
                             "block timestamp drives a comparison or calculation")]
    return []


def _detect_bad_randomness(source: str, _functions) -> List[Dict]:
    if re.search(r"blockhash\s*\(", source) \
            or re.search(r"(keccak256|sha256)\s*\([^;)]*block\.(timestamp|number|difficulty|prevrandao|coinbase)", source) \
            or re.search(r"block\.(timestamp|number|difficulty|prevrandao|coinbase)[^;\n]*%", source):
        return [_finding("bad_randomness", 0.9,
                         "randomness derives from a miner-influenced block value")]
    return []


def _detect_denial_of_service(source: str, functions) -> List[Dict]:
    for name, _header, body in functions:
        if not _LOOP.search(body):
            continue
        if _CALL.search(body):
            return [_finding("denial_of_service", 0.85,
                             f"`{name}` pushes value to recipients inside a loop, so one failure blocks all")]
        if _BOUND_GUARD.search(body):
            continue
        if _DYNAMIC_BOUND.search(body):
            return [_finding("denial_of_service", 0.75,
                             f"`{name}` iterates an unbounded collection and writes state")]
        if re.search(r"<\s*(?:count|amount|n)\b", body):
            return [_finding("denial_of_service", 0.65,
                             f"`{name}` loops over a caller-supplied count with no cap")]
    return []


def _detect_front_running(source: str, functions) -> List[Dict]:
    if re.search(r"\bcommitments?\b", source, re.IGNORECASE):
        for name, _header, body in functions:
            commitment = re.search(r"keccak256\s*\([^;]*", body)
            if commitment and re.search(r"\bcommitments?\b", body) \
                    and "msg.sender" not in commitment.group(0):
                return [_finding("front_running", 0.75,
                                 f"`{name}` checks a commitment that is not bound to the sender")]
        return []
    for name, _header, body in functions:
        if re.search(r"\b(highestBidder|winner|buyer|recipient)\s*=\s*msg\.sender", body) \
                and not re.search(r"\b(deadline|commitment)\b", body) \
                and not re.search(r"keccak256", body):
            return [_finding("front_running", 0.7,
                             f"`{name}` awards a scarce slot on a first-come basis with no commit-reveal")]
    if re.search(r"\b(swap|trade|exchange|order)\w*\s*\(", source) \
            and not re.search(r"\b(minOut|maxIn|minAmount|deadline|slippage)\w*", source):
        return [_finding("front_running", 0.6,
                         "order execution has no slippage or deadline bound")]
    return []


def _detect_short_address(source: str, _functions) -> List[Dict]:
    packed = re.search(r"calldataload|bytes32\s*\([^;]*\)\s*\)?\s*>>\s*96", source)
    if packed and not re.search(r"\.length\s*(?:==|!=|<=|>=|<|>)", source):
        return [_finding("short_address", 0.85,
                         "a packed address is decoded from calldata without a length check")]
    return []


def _detect_delegatecall(source: str, functions) -> List[Dict]:
    for name, _header, body in functions:
        if re.search(r"\.delegatecall\s*[({]", body) and not re.search(r"\bmsg\.sender\b", body):
            return [_finding("delegatecall", 0.8,
                             f"`{name}` delegatecalls a caller-supplied target")]
    return []


def _detect_selfdestruct(source: str, functions) -> List[Dict]:
    for name, _header, body in functions:
        if re.search(r"\b(selfdestruct|suicide)\s*\(", body) and not re.search(r"\bmsg\.sender\b", body):
            return [_finding("selfdestruct", 0.85,
                             f"`{name}` can destroy the contract without an authorization check")]
    return []


_RULES = (
    _detect_access_control,
    _detect_reentrancy,
    _detect_arithmetic,
    _detect_unchecked_low_level,
    _detect_time_manipulation,
    _detect_bad_randomness,
    _detect_denial_of_service,
    _detect_front_running,
    _detect_short_address,
    _detect_delegatecall,
    _detect_selfdestruct,
)


def detect_patterns(source: str) -> List[Dict]:
    """Return every rule finding for a Solidity source string."""
    functions = _extract_function_definitions(source)
    findings: List[Dict] = []
    for rule in _RULES:
        findings.extend(rule(source, functions))
    return findings


def tag_categories(source: str) -> List[Dict]:
    """Category tags sorted by confidence, highest first, one per category."""
    best: Dict[str, Dict] = {}
    for finding in detect_patterns(source):
        current = best.get(finding["category"])
        if current is None or finding["confidence"] > current["confidence"]:
            best[finding["category"]] = finding
    return sorted(best.values(), key=lambda item: item["confidence"], reverse=True)
