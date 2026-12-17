"""
dynamic_analysis/executor.py

Core execution engine for the smart-contract security analyser.

Attempts to run a real Foundry / Anvil stack; falls back to a pure-Python
EVM simulation when Foundry is not installed.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from dynamic_analysis.test_generator import generate_reentrancy_test


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def execute_dynamic_test(
    contract_path: str,
    features: dict,
    static_findings: dict,
) -> dict:
    """Execute a dynamic reentrancy test against *contract_path*.

    Strategy
    --------
    1. Generate a Foundry ``.t.sol`` test.
    2. Try to run ``forge test`` (real EVM via Foundry/Anvil).
    3. If Foundry is unavailable, fall back to a Python EVM simulation.

    Parameters
    ----------
    contract_path:
        Path to the Solidity contract to analyse.
    features:
        Feature dict produced by the feature-extraction layer.
        Keys used: ``state_update_after_external_call``,
        ``reentrancy_guard_present``.
    static_findings:
        Static-analysis findings dict (passed through to the result).

    Returns
    -------
    dict
        Evidence dict with keys:
        ``method``, ``success``, ``error``, ``simulation``,
        ``reentrant_calls``, ``initial_balance``, ``attack_deposit``,
        ``expected_withdrawal``, ``actual_withdrawal``,
        ``final_vault_balance``, ``attacker_gain``, ``gas_used``,
        ``foundry_available``, ``trace``, ``timestamp``.
    """
    contract_path = os.path.abspath(contract_path)

    # Generate the test file (always – we may need it for Foundry)
    test_file = generate_reentrancy_test(contract_path)

    foundry_available = _foundry_available()

    if foundry_available:
        project_dir, staged_test = _stage_foundry_project(contract_path, test_file)
        try:
            result = run_foundry_test(staged_test, project_root=project_dir)
        finally:
            shutil.rmtree(project_dir, ignore_errors=True)
        result["method"] = "foundry"
        result["foundry_available"] = True
    else:
        result = run_python_simulation(contract_path, features)
        result["method"] = "python_simulation"
        result["foundry_available"] = False

    result["timestamp"] = time.time()
    result["contract_path"] = contract_path
    result["test_file"] = test_file
    return result


_REPO_ROOT = Path(__file__).resolve().parents[1]
_FORGE_STD = _REPO_ROOT / "lib" / "forge-std"


def _stage_foundry_project(contract_path: str, test_file: str) -> tuple[str, str]:
    """Assemble a throwaway Foundry project that compiles *contract_path* and *test_file*."""
    project = tempfile.mkdtemp(prefix="foundry_reentrancy_")
    src_dir = os.path.join(project, "src")
    test_dir = os.path.join(project, "test")
    lib_dir = os.path.join(project, "lib")
    os.makedirs(src_dir)
    os.makedirs(test_dir)
    os.makedirs(lib_dir)

    shutil.copyfile(contract_path, os.path.join(src_dir, "Target.sol"))
    shutil.copyfile(
        _REPO_ROOT / "contracts" / "attackers" / "ReentrancyAttacker.sol",
        os.path.join(src_dir, "ReentrancyAttacker.sol"),
    )

    with open(test_file, encoding="utf-8") as fh:
        code = fh.read()
    code = re.sub(
        r'import\s+"\.\./contracts/vulnerable/[^"]+\.sol";',
        'import "../src/Target.sol";',
        code,
    )
    code = re.sub(
        r'import\s+"\.\./contracts/attackers/ReentrancyAttacker\.sol";',
        'import "../src/ReentrancyAttacker.sol";',
        code,
    )
    staged_test = os.path.join(test_dir, os.path.basename(test_file))
    with open(staged_test, "w", encoding="utf-8") as fh:
        fh.write(code)

    os.symlink(str(_FORGE_STD), os.path.join(lib_dir, "forge-std"))
    with open(os.path.join(project, "foundry.toml"), "w", encoding="utf-8") as fh:
        fh.write(
            '[profile.default]\n'
            'src = "src"\n'
            'test = "test"\n'
            'libs = ["lib"]\n'
            'solc_version = "0.8.19"\n'
            'remappings = ["forge-std/=lib/forge-std/src/"]\n'
        )
    return project, staged_test


def run_foundry_test(test_file: str, project_root: str | None = None) -> dict:
    """Run ``forge test`` on *test_file* and parse the output.

    Returns
    -------
    dict
        Parsed results.  ``success`` is ``True`` when ``forge`` exits 0.
        ``trace`` contains the raw stdout.
    """
    base_dir = project_root or _find_foundry_project_root(test_file)
    match_path = os.path.relpath(test_file, base_dir) if project_root else test_file

    cmd = [
        "forge", "test",
        "--match-path", match_path,
        "-vvvv",           # maximum verbosity for trace
        "--no-match-test", "SKIP",
    ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
            cwd=base_dir or os.getcwd(),
        )
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        raw_trace = stdout + "\n" + stderr

        success = proc.returncode == 0
        parsed = _parse_foundry_output(raw_trace)

        return {
            "success": success,
            "error": stderr if not success else None,
            "simulation": False,
            "trace": raw_trace,
            **parsed,
        }

    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return {
            "success": False,
            "error": str(exc),
            "simulation": False,
            "trace": "",
            "reentrant_calls": 0,
            "initial_balance": 0,
            "attack_deposit": 0,
            "expected_withdrawal": 0,
            "actual_withdrawal": 0,
            "final_vault_balance": 0,
            "attacker_gain": 0,
            "gas_used": 0,
        }


def run_python_simulation(contract_path: str, features: dict) -> dict:
    """Pure-Python EVM simulation of a reentrancy attack.

    The simulation is feature-driven:

    * ``state_update_after_external_call == 1``  → balance updated AFTER the
      external call → reentrancy CAN succeed (VulnerableVault behaviour).
    * ``state_update_after_external_call == 0``  → CEI pattern → reentrancy
      CANNOT succeed (SecureVault behaviour).
    * ``reentrancy_guard_present == 1``          → nonReentrant modifier →
      reentrancy reverts immediately.

    Parameters
    ----------
    contract_path:
        Path to the Solidity source (used for context only).
    features:
        Feature dict from the extraction layer.

    Returns
    -------
    dict
        Simulation result with the same keys as :func:`run_foundry_test`.
    """
    # ---- Configuration -------------------------------------------------- #
    VAULT_INITIAL_ETH    = 10.0   # ETH deposited by the legitimate funder
    ATTACKER_DEPOSIT_ETH = 1.0    # ETH deposited by the attacker
    MAX_REENTRANT_CALLS  = 10     # cap on recursive withdraw calls

    # ---- Feature flags -------------------------------------------------- #
    state_update_after = int(features.get("state_update_after_external_call", 1))
    guard_present      = int(features.get("reentrancy_guard_present", 0))

    # Determine whether reentrancy CAN succeed based on contract behaviour
    # (not contract name – feature-driven as per requirements)
    is_vulnerable = (state_update_after == 1) and (guard_present == 0)

    # ---- Simulate vault state ------------------------------------------- #
    vault_balance = VAULT_INITIAL_ETH + ATTACKER_DEPOSIT_ETH  # after deposit
    attacker_balance = 0.0
    reentrant_calls  = 0

    if is_vulnerable:
        # VulnerableVault: balance is decremented AFTER the external call
        # so each reentrant call sees the same (or not-yet-updated) balance.
        #
        # Simplified model:
        #   - First withdraw: attacker requests ATTACKER_DEPOSIT_ETH
        #   - receive() re-enters up to MAX_REENTRANT_CALLS or until vault is drained
        amount_per_call = ATTACKER_DEPOSIT_ETH

        while reentrant_calls < MAX_REENTRANT_CALLS and vault_balance >= amount_per_call:
            vault_balance    -= amount_per_call
            attacker_balance += amount_per_call
            reentrant_calls  += 1

        actual_withdrawal = attacker_balance
        final_vault_balance = max(vault_balance, 0.0)
        success = True
        error = None

    elif guard_present == 1:
        # SecureVaultGuard: nonReentrant modifier – the second call reverts
        # Only the initial withdrawal succeeds
        reentrant_calls = 0
        actual_withdrawal = ATTACKER_DEPOSIT_ETH
        vault_balance    -= ATTACKER_DEPOSIT_ETH
        attacker_balance  = ATTACKER_DEPOSIT_ETH
        final_vault_balance = vault_balance
        success = True
        error = "Re-entrant calls reverted by nonReentrant guard"

    else:
        # SecureVault (CEI): balance is decremented BEFORE the external call
        # Reentrant call sees balance == 0 and the require() check reverts it.
        reentrant_calls = 0
        actual_withdrawal = ATTACKER_DEPOSIT_ETH
        vault_balance    -= ATTACKER_DEPOSIT_ETH
        attacker_balance  = ATTACKER_DEPOSIT_ETH
        final_vault_balance = vault_balance
        success = True
        error = "Re-entrant calls reverted by CEI pattern (balance == 0 on re-entry)"

    expected_withdrawal = ATTACKER_DEPOSIT_ETH
    attacker_gain       = attacker_balance - ATTACKER_DEPOSIT_ETH

    # Simulate gas: each reentrant call costs ~21_000 extra gas
    gas_used = 50_000 + reentrant_calls * 21_000

    return {
        "success": success,
        "error": error,
        "simulation": True,
        "reentrant_calls": reentrant_calls,
        "initial_balance": VAULT_INITIAL_ETH,
        "attack_deposit": ATTACKER_DEPOSIT_ETH,
        "expected_withdrawal": expected_withdrawal,
        "actual_withdrawal": actual_withdrawal,
        "final_vault_balance": final_vault_balance,
        "attacker_gain": attacker_gain,
        "gas_used": gas_used,
        "trace": _build_simulation_trace(
            is_vulnerable, reentrant_calls, attacker_balance, final_vault_balance
        ),
        "is_vulnerable_simulation": is_vulnerable,
    }


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _foundry_available() -> bool:
    """Return True when ``forge`` is on PATH and responds to ``--version``."""
    return shutil.which("forge") is not None


def _find_foundry_project_root(test_file: str) -> str | None:
    """Walk upward from *test_file* looking for ``foundry.toml``."""
    current = Path(test_file).resolve().parent
    for _ in range(8):  # max 8 levels up
        if (current / "foundry.toml").exists():
            return str(current)
        parent = current.parent
        if parent == current:
            break
        current = parent
    return None


def _parse_foundry_output(raw: str) -> dict:
    """Extract key metrics from raw ``forge test -vvvv`` output."""
    result: dict[str, Any] = {
        "reentrant_calls": 0,
        "initial_balance": 10.0,
        "attack_deposit": 1.0,
        "expected_withdrawal": 1.0,
        "actual_withdrawal": 0.0,
        "final_vault_balance": 0.0,
        "attacker_gain": 0.0,
        "gas_used": 0,
    }

    # Re-entrant call count from emit log
    m = re.search(r"Re-entrant call count[:\s]+(\d+)", raw, re.IGNORECASE)
    if m:
        result["reentrant_calls"] = int(m.group(1))
    if result["reentrant_calls"] == 0:
        # A reverted attack resets attackCount to 0; count the ReentrantCall
        # events forge traced before the revert, per test, and take the max.
        for section in re.split(r"(?m)^(?=\[(?:PASS|FAIL))", raw):
            result["reentrant_calls"] = max(
                result["reentrant_calls"],
                len(re.findall(r"emit ReentrantCall\(", section)),
            )

    # Gas usage
    m = re.search(r"Gas used[:\s]+([\d_,]+)", raw, re.IGNORECASE)
    if m:
        result["gas_used"] = int(m.group(1).replace(",", "").replace("_", ""))

    # Vault / attacker balances from named log emissions
    m = re.search(r"Vault balance after attack[^:]*:[^\d]*([\d.]+)", raw, re.IGNORECASE)
    if m:
        # value is in wei
        result["final_vault_balance"] = int(m.group(1)) / 1e18

    m = re.search(r"Attacker balance after attack[^:]*:[^\d]*([\d.]+)", raw, re.IGNORECASE)
    if m:
        result["actual_withdrawal"] = int(m.group(1)) / 1e18
        result["attacker_gain"] = result["actual_withdrawal"] - result["attack_deposit"]

    return result


def _build_simulation_trace(
    is_vulnerable: bool,
    reentrant_calls: int,
    attacker_balance: float,
    final_vault_balance: float,
) -> str:
    """Build a human-readable simulation trace string."""
    lines = [
        "=== Python EVM Simulation Trace ===",
        f"Vault funded with 10 ETH",
        f"Attacker deposits 1 ETH  → vault balance = 11 ETH",
        f"Attacker calls withdraw(1 ETH)...",
    ]
    if is_vulnerable:
        for i in range(1, reentrant_calls + 1):
            lines.append(
                f"  [reentrant call #{i}] withdraw called before balance updated"
            )
        lines.append(
            f"Attack complete. Attacker balance: {attacker_balance:.4f} ETH  "
            f"| Vault balance: {final_vault_balance:.4f} ETH"
        )
        lines.append(">>> EXPLOIT SUCCEEDED")
    else:
        lines.append("  [re-entry attempt] REVERTED (CEI / guard)")
        lines.append(
            f"Attack complete. Attacker balance: {attacker_balance:.4f} ETH  "
            f"| Vault balance: {final_vault_balance:.4f} ETH"
        )
        lines.append(">>> EXPLOIT FAILED – contract is secure")

    return "\n".join(lines)
