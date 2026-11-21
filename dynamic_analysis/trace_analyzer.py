"""
dynamic_analysis/trace_analyzer.py

Analyzes execution traces (from Foundry or the Python simulation) and
extracts structured information used by the decision engine.
"""

from __future__ import annotations

import re
from typing import Any


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze_trace(trace_data: dict) -> dict:
    """Analyze an execution-trace dict and return structured findings.

    Parameters
    ----------
    trace_data:
        The ``dict`` returned by :func:`executor.execute_dynamic_test`.
        Expected keys: ``trace`` (str), ``simulation`` (bool),
        ``reentrant_calls`` (int), ``gas_used`` (int).

    Returns
    -------
    dict
        ``{reentrant_calls, state_changes, gas_usage, call_sequence}``
    """
    raw_trace: str = trace_data.get("trace", "") or ""
    simulation: bool = bool(trace_data.get("simulation", True))

    if simulation:
        # For Python-simulated traces we already have structured data
        reentrant_calls = int(trace_data.get("reentrant_calls", 0))
        gas_usage       = int(trace_data.get("gas_used", 0))
        state_changes   = _extract_state_changes_simulation(trace_data)
        call_sequence   = build_call_sequence(trace_data)
    else:
        # Parse raw Foundry / forge test output
        parsed          = parse_foundry_trace(raw_trace)
        reentrant_calls = parsed.get("reentrant_calls", 0)
        gas_usage       = parsed.get("gas_used", 0)
        state_changes   = parsed.get("state_changes", [])
        call_sequence   = build_call_sequence(parsed)

    return {
        "reentrant_calls": reentrant_calls,
        "state_changes":   state_changes,
        "gas_usage":       gas_usage,
        "call_sequence":   call_sequence,
    }


def parse_foundry_trace(raw_trace: str) -> dict:
    """Parse a raw ``forge test -vvvv`` trace string into a structured dict.

    Parameters
    ----------
    raw_trace:
        The combined stdout + stderr from a ``forge test`` invocation.

    Returns
    -------
    dict
        Structured trace with keys: ``reentrant_calls``, ``gas_used``,
        ``state_changes``, ``calls``, ``logs``.
    """
    result: dict[str, Any] = {
        "reentrant_calls": 0,
        "gas_used":        0,
        "state_changes":   [],
        "calls":           [],
        "logs":            [],
    }

    if not raw_trace:
        return result

    # ---- Re-entrant call count ------------------------------------------ #
    m = re.search(r"Re-entrant call count[:\s]+(\d+)", raw_trace, re.IGNORECASE)
    if m:
        result["reentrant_calls"] = int(m.group(1))
    else:
        # Count explicit "re-entrant call #N" lines
        result["reentrant_calls"] = len(
            re.findall(r"\[reentrant call", raw_trace, re.IGNORECASE)
        )

    # ---- Gas usage ------------------------------------------------------ #
    m = re.search(r"Gas used[:\s]+([\d_,]+)", raw_trace, re.IGNORECASE)
    if m:
        result["gas_used"] = int(m.group(1).replace(",", "").replace("_", ""))

    # ---- State changes from emit log lines ------------------------------ #
    for label_match in re.finditer(
        r"emit log_named_uint\(\"([^\"]+)\",\s*([\d]+)\)", raw_trace
    ):
        label = label_match.group(1)
        value = int(label_match.group(2))
        result["state_changes"].append({"label": label, "value": value})

    # Also capture Forge-formatted "  <label>: <value>" log lines
    for log_match in re.finditer(
        r"^\s+([A-Za-z][A-Za-z0-9 _]+):\s+([\d.e+]+)", raw_trace, re.MULTILINE
    ):
        result["state_changes"].append(
            {"label": log_match.group(1).strip(), "value": log_match.group(2).strip()}
        )

    # ---- Call tree (simplified) ----------------------------------------- #
    # Forge prints call frames as "  ├─ [<gas>] <addr>::<fn>(...)".
    for call_match in re.finditer(
        r"[├└]─+\s+\[(\d+)\]\s+([0-9a-fA-Fx]+)::(\w+)\(([^)]*)\)",
        raw_trace,
    ):
        result["calls"].append(
            {
                "gas":      int(call_match.group(1)),
                "address":  call_match.group(2),
                "function": call_match.group(3),
                "args":     call_match.group(4),
            }
        )

    # ---- Log lines ------------------------------------------------------ #
    for log_match in re.finditer(r'emit log\("([^"]+)"\)', raw_trace):
        result["logs"].append(log_match.group(1))

    return result


def build_call_sequence(trace: dict) -> list:
    """Build a human-readable ordered call sequence from a trace dict.

    Works with both the structured dict from :func:`parse_foundry_trace` and
    the raw result dict from :func:`executor.run_python_simulation`.

    Parameters
    ----------
    trace:
        Any dict that may contain ``calls``, ``reentrant_calls``, or
        ``trace`` (string) keys.

    Returns
    -------
    list[str]
        Ordered list of call descriptions, e.g.
        ``["setUp()", "vault.deposit(10 ETH)", "attacker.attack(1 ETH)", ...]``.
    """
    sequence: list[str] = []

    # --- Standard setup steps -------------------------------------------- #
    sequence.append("setUp() – deploy VulnerableVault + ReentrancyAttacker")
    sequence.append("vault.deposit{value: 10 ETH}() – funder seeds vault")
    sequence.append("attacker.attack{value: 1 ETH}() – attacker initiates exploit")
    sequence.append("vault.withdraw(1 ETH) – initial withdraw call")

    # --- Re-entrant calls ------------------------------------------------- #
    reentrant_calls = int(trace.get("reentrant_calls", 0))
    for i in range(1, reentrant_calls + 1):
        sequence.append(
            f"  └─ [re-entry #{i}] attacker.receive() → vault.withdraw(1 ETH)"
        )

    # --- Forge call frames (if available) --------------------------------- #
    for call in trace.get("calls", []):
        entry = f"{call.get('function', '?')}({call.get('args', '')}) [gas={call.get('gas', '?')}]"
        if entry not in sequence:
            sequence.append(entry)

    # --- Final state summary --------------------------------------------- #
    simulation_trace: str = trace.get("trace", "") or ""
    if "EXPLOIT SUCCEEDED" in simulation_trace:
        sequence.append(">>> RESULT: Exploit succeeded – vault drained")
    elif "EXPLOIT FAILED" in simulation_trace:
        sequence.append(">>> RESULT: Exploit failed – contract is secure")
    else:
        sequence.append(">>> RESULT: Unknown – check raw trace")

    return sequence
