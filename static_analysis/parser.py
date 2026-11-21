"""
static_analysis/parser.py
--------------------------
Regex-based Solidity source code parser.
Extracts structural information from .sol files without requiring solc.
"""

import re
import os
from typing import List, Dict, Any, Optional


# ---------------------------------------------------------------------------
# Compiled patterns
# ---------------------------------------------------------------------------

_RE_PRAGMA        = re.compile(r'pragma\s+solidity\s+([^;]+);', re.IGNORECASE)
_RE_SPDX          = re.compile(r'//\s*SPDX-License-Identifier:\s*(.+)')
_RE_CONTRACT_DEF  = re.compile(r'\b(contract|library|interface|abstract\s+contract)\s+(\w+)(?:\s+is\s+([^{]+))?\s*\{', re.IGNORECASE)
_RE_FUNC_DEF      = re.compile(
    r'\bfunction\s+(\w+)\s*\(([^)]*)\)\s*((?:public|private|internal|external|view|pure|payable|virtual|override|returns\s*\([^)]*\)|\s)*)',
    re.IGNORECASE,
)
_RE_STATE_VAR     = re.compile(
    r'^\s*(address|bool|uint\d*|int\d*|bytes\d*|string|mapping\s*\([^)]+\)|[A-Z]\w+)\s+(public|private|internal|constant|immutable|\s)*(\w+)\s*(?:=|;)',
    re.MULTILINE,
)
_RE_MAPPING       = re.compile(r'\bmapping\s*\(([^)]+)\)', re.IGNORECASE)
_RE_MODIFIER_DEF  = re.compile(r'\bmodifier\s+(\w+)\s*\(([^)]*)\)', re.IGNORECASE)
_RE_MODIFIER_USE  = re.compile(r'\bfunction\s+\w+\s*\([^)]*\)\s*((?:\w+\s*)*)\{', re.IGNORECASE)
_RE_EXT_CALL      = re.compile(r'(\w+)\.call\s*[\({]', re.IGNORECASE)
_RE_CALL_VALUE    = re.compile(r'\.call\s*\{[^}]*value\s*:', re.IGNORECASE)
_RE_CALL_VALUE2   = re.compile(r'\.call\.value\s*\(', re.IGNORECASE)
_RE_SEND          = re.compile(r'(\w+)\.(send|transfer)\s*\(', re.IGNORECASE)
_RE_DELEGATECALL  = re.compile(r'(\w+)\.delegatecall\s*[\({]', re.IGNORECASE)
_RE_STATICCALL    = re.compile(r'(\w+)\.staticcall\s*[\({]', re.IGNORECASE)
_RE_PAYABLE_FUNC  = re.compile(r'\bfunction\s+(\w+)[^{]*\bpayable\b[^{]*\{', re.IGNORECASE)
_RE_PAYABLE_FB    = re.compile(r'\bfallback\s*\([^)]*\)\s*(external\s+)?payable', re.IGNORECASE)
_RE_RECEIVE       = re.compile(r'\breceive\s*\(\s*\)\s*external\s+payable', re.IGNORECASE)
_RE_REQUIRE       = re.compile(r'\brequire\s*\(([^;]+);', re.IGNORECASE)
_RE_REVERT        = re.compile(r'\brevert\s*[\w(]', re.IGNORECASE)
_RE_EMIT          = re.compile(r'\bemit\s+(\w+)\s*\(', re.IGNORECASE)
_RE_EVENT_DEF     = re.compile(r'\bevent\s+(\w+)\s*\(', re.IGNORECASE)
_RE_STRUCT        = re.compile(r'\bstruct\s+(\w+)\s*\{', re.IGNORECASE)
_RE_ENUM          = re.compile(r'\benum\s+(\w+)\s*\{', re.IGNORECASE)
_RE_IMPORT        = re.compile(r'import\s+["\']([^"\']+)["\']', re.IGNORECASE)
_RE_NONREENTRANT  = re.compile(r'\bnonReentrant\b')
_RE_REENTRANCYG   = re.compile(r'\bReentrancyGuard\b')
_RE_COMMENT_LINE  = re.compile(r'//.*')
_RE_COMMENT_BLOCK = re.compile(r'/\*.*?\*/', re.DOTALL)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def parse_contract(sol_file_path: str) -> dict:
    """
    Parse a Solidity source file and return structured AST-like information.

    Returns a dict with the following top-level keys:
        - file_path         : str
        - pragma            : str
        - spdx_license      : str
        - imports           : List[str]
        - contracts         : List[dict]  (one per contract/library/interface)
        - raw_source        : str

    Each contract dict contains:
        - name              : str
        - kind              : "contract" | "library" | "interface"
        - inherits          : List[str]
        - state_variables   : List[dict]
        - functions         : List[dict]
        - modifiers         : List[dict]
        - events            : List[str]
        - structs           : List[str]
        - enums             : List[str]
        - mappings          : List[str]
        - has_payable_fallback : bool
        - has_receive       : bool
    """
    if not os.path.isfile(sol_file_path):
        return {"error": f"File not found: {sol_file_path}"}

    with open(sol_file_path, "r", encoding="utf-8", errors="replace") as fh:
        source = fh.read()

    return parse_source(source, sol_file_path)


def parse_source(source: str, file_path: str = "<inline>") -> dict:
    """
    Parse Solidity source text (string) and return the same structure as
    parse_contract().
    """
    clean = _strip_comments(source)

    pragma      = _extract_pragma(clean)
    spdx        = _extract_spdx(source)  # SPDX is in comment, use original
    imports     = _extract_imports(clean)
    contracts   = _extract_contracts(clean, source)

    return {
        "file_path":    file_path,
        "pragma":       pragma,
        "spdx_license": spdx,
        "imports":      imports,
        "contracts":    contracts,
        "raw_source":   source,
    }


# ---------------------------------------------------------------------------
# Component extractors
# ---------------------------------------------------------------------------

def _strip_comments(source: str) -> str:
    """Remove single-line and block comments, preserving line structure."""
    source = _RE_COMMENT_BLOCK.sub(lambda m: "\n" * m.group(0).count("\n"), source)
    source = _RE_COMMENT_LINE.sub("", source)
    return source


def _extract_pragma(source: str) -> str:
    m = _RE_PRAGMA.search(source)
    return m.group(1).strip() if m else "unknown"


def _extract_spdx(source: str) -> str:
    m = _RE_SPDX.search(source)
    return m.group(1).strip() if m else "unknown"


def _extract_imports(source: str) -> List[str]:
    return _RE_IMPORT.findall(source)


def _extract_contracts(clean: str, raw: str) -> List[dict]:
    contracts = []
    for m in _RE_CONTRACT_DEF.finditer(clean):
        kind_raw   = m.group(1).lower().replace("abstract contract", "abstract")
        name       = m.group(2)
        inherits_s = m.group(3) or ""
        inherits   = [x.strip() for x in inherits_s.split(",") if x.strip()]

        # Extract body between matching braces
        body_start = m.end()
        body       = _extract_brace_body(clean, body_start)

        contracts.append({
            "name":               name,
            "kind":               kind_raw,
            "inherits":           inherits,
            "state_variables":    _extract_state_variables(body),
            "functions":          _extract_functions(body, raw),
            "modifiers":          _extract_modifier_defs(body),
            "events":             _RE_EVENT_DEF.findall(body),
            "structs":            _RE_STRUCT.findall(body),
            "enums":              _RE_ENUM.findall(body),
            "mappings":           [m2.group(0) for m2 in _RE_MAPPING.finditer(body)],
            "has_payable_fallback": bool(_RE_PAYABLE_FB.search(body)),
            "has_receive":        bool(_RE_RECEIVE.search(body)),
        })

    return contracts


def _extract_brace_body(source: str, start: int) -> str:
    """Return text inside the outermost {} starting at or after `start`."""
    depth  = 0
    i      = start
    result = []
    opened = False
    while i < len(source):
        ch = source[i]
        if ch == '{':
            depth += 1
            opened = True
        elif ch == '}':
            depth -= 1
            if opened and depth <= 0:
                result.append(ch)
                break
        if opened:
            result.append(ch)
        i += 1
    return "".join(result)


def _extract_state_variables(body: str) -> List[dict]:
    """
    Extract state variable declarations from a contract body.
    Returns a list of dicts with keys: type, visibility, name.
    """
    variables = []
    # Match lines that look like state variable declarations (not inside functions)
    # Heuristic: top-level declarations are lines outside nested braces
    lines = body.splitlines()
    depth = 0
    for line in lines:
        depth += line.count('{') - line.count('}')
        if depth > 1:  # inside function/modifier body
            continue
        m = _RE_STATE_VAR.match(line)
        if m:
            vtype   = m.group(1).strip()
            vis_raw = m.group(2) or ""
            vis     = vis_raw.strip() if vis_raw else "internal"
            vname   = m.group(3).strip()
            if vname and vname not in ("function", "modifier", "event", "struct"):
                variables.append({"type": vtype, "visibility": vis, "name": vname})

    return variables


def _extract_functions(body: str, raw_source: str) -> List[dict]:
    """Extract all function definitions with their attributes."""
    functions = []
    for m in _RE_FUNC_DEF.finditer(body):
        func_name    = m.group(1)
        params_raw   = m.group(2).strip()
        attrs_raw    = m.group(3).strip() if m.group(3) else ""

        visibility  = _pick_one(attrs_raw, ["public", "private", "internal", "external"], "internal")
        mutability  = _pick_one(attrs_raw, ["pure", "view", "payable"], "nonpayable")
        is_virtual  = "virtual" in attrs_raw
        is_override = "override" in attrs_raw

        # Extract modifiers: words in attrs that are not known keywords
        known_kw    = {"public","private","internal","external","pure","view","payable","virtual","override","returns"}
        modifiers   = [w for w in re.findall(r'\b(\w+)\b', attrs_raw) if w not in known_kw and not w.startswith("(")]

        # Extract function body
        brace_start = body.find('{', m.end())
        func_body   = ""
        if brace_start != -1:
            func_body = _extract_brace_body(body, brace_start)

        # Analyze body
        ext_calls    = _extract_external_calls_in_body(func_body)
        req_stmts    = _RE_REQUIRE.findall(func_body)
        has_revert   = bool(_RE_REVERT.search(func_body))
        low_level    = _extract_low_level_calls(func_body)
        emits        = _RE_EMIT.findall(func_body)

        functions.append({
            "name":           func_name,
            "parameters":     _parse_params(params_raw),
            "visibility":     visibility,
            "mutability":     mutability,
            "is_payable":     mutability == "payable",
            "is_virtual":     is_virtual,
            "is_override":    is_override,
            "modifiers":      modifiers,
            "external_calls": ext_calls,
            "low_level_calls": low_level,
            "require_stmts":  req_stmts,
            "has_revert":     has_revert,
            "emits":          emits,
            "body_snippet":   func_body[:300] if func_body else "",
        })

    return functions


def _parse_params(params_raw: str) -> List[dict]:
    """Parse function parameter string into list of {type, name} dicts."""
    if not params_raw.strip():
        return []
    params = []
    for part in params_raw.split(","):
        tokens = part.strip().split()
        if len(tokens) >= 2:
            params.append({"type": tokens[0], "name": tokens[-1]})
        elif len(tokens) == 1:
            params.append({"type": tokens[0], "name": ""})
    return params


def _extract_modifier_defs(body: str) -> List[dict]:
    mods = []
    for m in _RE_MODIFIER_DEF.finditer(body):
        mods.append({"name": m.group(1), "params": m.group(2).strip()})
    return mods


def _extract_external_calls_in_body(body: str) -> List[str]:
    calls = []
    for m in _RE_EXT_CALL.finditer(body):
        calls.append(m.group(0).strip())
    for m in _RE_CALL_VALUE.finditer(body):
        snippet = body[m.start():m.start()+60].replace("\n", " ")
        calls.append(snippet.strip())
    for m in _RE_SEND.finditer(body):
        calls.append(m.group(0).strip())
    return list(dict.fromkeys(calls))  # deduplicate, preserve order


def _extract_low_level_calls(body: str) -> List[str]:
    calls = []
    for pattern in (_RE_EXT_CALL, _RE_CALL_VALUE, _RE_DELEGATECALL, _RE_STATICCALL, _RE_CALL_VALUE2):
        for m in pattern.finditer(body):
            snippet = body[m.start():m.start()+80].replace("\n", " ")
            calls.append(snippet.strip())
    return list(dict.fromkeys(calls))


def _pick_one(text: str, options: List[str], default: str) -> str:
    for opt in options:
        if re.search(r'\b' + opt + r'\b', text, re.IGNORECASE):
            return opt
    return default


# ---------------------------------------------------------------------------
# Convenience re-exports for other modules
# ---------------------------------------------------------------------------

def get_all_functions(parsed: dict) -> List[dict]:
    """Flatten functions from all contracts in a parsed result."""
    funcs = []
    for c in parsed.get("contracts", []):
        funcs.extend(c.get("functions", []))
    return funcs


def get_all_state_variables(parsed: dict) -> List[dict]:
    """Flatten state variables from all contracts."""
    svars = []
    for c in parsed.get("contracts", []):
        svars.extend(c.get("state_variables", []))
    return svars


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    import json
    if len(sys.argv) < 2:
        print("Usage: python parser.py <contract.sol>")
        sys.exit(1)
    result = parse_contract(sys.argv[1])
    # Don't print raw_source in CLI - too verbose
    result.pop("raw_source", None)
    print(json.dumps(result, indent=2))
