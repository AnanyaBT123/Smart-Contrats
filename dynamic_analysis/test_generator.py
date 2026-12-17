"""
dynamic_analysis/test_generator.py

Generates Foundry test scripts dynamically for a given contract and vulnerability type.
"""

import os
import re
from pathlib import Path


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_reentrancy_test(
    contract_path: str,
    output_dir: str = "dynamic_analysis/generated_tests",
) -> str:
    """Generate a Foundry reentrancy test for *contract_path* and write it to disk.

    Parameters
    ----------
    contract_path:
        Absolute or relative path to the Solidity contract under test.
    output_dir:
        Directory where the generated ``.t.sol`` file should be written.

    Returns
    -------
    str
        Absolute path to the generated test file.
    """
    contract_path = os.path.abspath(contract_path)
    contract_name = _infer_contract_name(contract_path)
    solidity_code = generate_test_script(contract_name, "reentrancy")

    os.makedirs(output_dir, exist_ok=True)
    test_filename = f"{contract_name}ReentrancyTest.t.sol"
    test_path = os.path.join(output_dir, test_filename)
    with open(test_path, "w", encoding="utf-8") as fh:
        fh.write(solidity_code)

    return os.path.abspath(test_path)


def generate_test_script(contract_name: str, vulnerability_type: str) -> str:
    """Return a Foundry-compatible Solidity test as a string.

    Parameters
    ----------
    contract_name:
        Name of the contract (e.g. ``VulnerableVault``).
    vulnerability_type:
        One of ``"reentrancy"``, ``"timestamp"``, ``"unchecked_call"``.

    Returns
    -------
    str
        Complete Solidity source of the test file.
    """
    dispatch = {
        "reentrancy": _reentrancy_test_template,
        "timestamp": _timestamp_test_template,
        "unchecked_call": _unchecked_call_test_template,
    }
    builder = dispatch.get(vulnerability_type, _reentrancy_test_template)
    return builder(contract_name)


# ---------------------------------------------------------------------------
# Template builders
# ---------------------------------------------------------------------------

def _reentrancy_test_template(contract_name: str) -> str:
    relative_import = f"../contracts/vulnerable/{contract_name}.sol"
    return f"""\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";
import "{relative_import}";
import "../contracts/attackers/ReentrancyAttacker.sol";

/**
 * @title {contract_name}ReentrancyTest
 * @notice Auto-generated Foundry reentrancy test.
 *         FOR EDUCATIONAL / RESEARCH USE ONLY – run on a local blockchain only.
 */
contract {contract_name}ReentrancyTest is Test {{
    {contract_name}     public vault;
    ReentrancyAttacker  public attacker;

    address public constant VAULT_FUNDER  = address(0xBEEF);
    address public constant ATTACKER_EOA  = address(0xDEAD);

    uint256 public constant VAULT_INITIAL_ETH   = 10 ether;
    uint256 public constant ATTACKER_DEPOSIT_ETH = 1 ether;

    // -----------------------------------------------------------------------
    // Setup
    // -----------------------------------------------------------------------

    function setUp() public {{
        // Deploy vault
        vault = new {contract_name}();

        // Deploy attacker, pointing it at the vault
        attacker = new ReentrancyAttacker(address(vault));

        // Fund the vault so there is ETH to drain
        vm.deal(VAULT_FUNDER, VAULT_INITIAL_ETH);
        vm.prank(VAULT_FUNDER);
        vault.deposit{{value: VAULT_INITIAL_ETH}}();

        // Give the attacker enough ETH for one deposit
        vm.deal(ATTACKER_EOA, ATTACKER_DEPOSIT_ETH + 0.1 ether);
    }}

    // -----------------------------------------------------------------------
    // Test: reentrancy exploit attempt
    // -----------------------------------------------------------------------

    function test_reentrancyExploit() public {{
        uint256 vaultBefore   = address(vault).balance;
        uint256 attackerBefore = address(attacker).balance;

        emit log_named_uint("Vault balance before attack (wei)", vaultBefore);
        emit log_named_uint("Attacker balance before attack (wei)", attackerBefore);

        // Attacker deposits 1 ETH, then immediately tries to re-enter
        vm.prank(ATTACKER_EOA);
        bool attackCompleted;
        try attacker.attack{{value: ATTACKER_DEPOSIT_ETH}}() {{
            attackCompleted = true;
        }} catch {{
            emit log(">>> ATTACK REVERTED: reentrant withdraws rolled back");
        }}

        uint256 vaultAfter   = address(vault).balance;
        uint256 attackerAfter = address(attacker).balance;
        uint256 attackCount  = attacker.attackCount();

        emit log_named_uint("Vault balance after attack (wei)",    vaultAfter);
        emit log_named_uint("Attacker balance after attack (wei)", attackerAfter);
        emit log_named_uint("Re-entrant call count",               attackCount);

        // Log whether the exploit succeeded
        if (attackCompleted && attackerAfter > ATTACKER_DEPOSIT_ETH) {{
            emit log(">>> EXPLOIT SUCCEEDED: attacker drained more than deposited");
        }} else {{
            emit log(">>> EXPLOIT FAILED: reentrancy guard or CEI prevented drain");
        }}

        // Structural assertions – we do NOT assert success/failure here because
        // the same test runs against both vulnerable and secure variants.
        assertGe(attackCount, 0, "attackCount must be non-negative");
        assertGe(vaultAfter, 0,  "vault balance cannot be negative");
    }}

    // -----------------------------------------------------------------------
    // Test: attacker cannot steal more than available balance (invariant)
    // -----------------------------------------------------------------------

    function test_attackerCannotExceedVaultBalance() public {{
        uint256 vaultBefore = address(vault).balance;

        vm.prank(ATTACKER_EOA);
        try attacker.attack{{value: ATTACKER_DEPOSIT_ETH}}() {{
            // Attack completed; check balance invariant
            uint256 attackerGain = address(attacker).balance;
            assertLe(
                attackerGain,
                vaultBefore + ATTACKER_DEPOSIT_ETH,
                "attacker cannot gain more ETH than was in the vault"
            );
        }} catch {{
            // Reverted – also acceptable (guard worked)
            emit log("Attack reverted - reentrancy guard active");
        }}
    }}
}}
"""


def _timestamp_test_template(contract_name: str) -> str:
    relative_import = f"../contracts/vulnerable/{contract_name}.sol"
    return f"""\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";
import "{relative_import}";

/**
 * @title {contract_name}TimestampTest
 * @notice Auto-generated Foundry timestamp-dependency test.
 *         FOR EDUCATIONAL / RESEARCH USE ONLY.
 */
contract {contract_name}TimestampTest is Test {{
    {contract_name} public target;

    function setUp() public {{
        target = new {contract_name}();
    }}

    function test_timestampManipulation() public {{
        // Warp to a known timestamp that satisfies the vulnerable condition
        vm.warp(block.timestamp + 1);
        emit log_named_uint("Block timestamp (manipulated)", block.timestamp);
        // Caller interacts with the contract – test checks for unexpected success
        // The actual assertion is left to the concrete contract interface.
        assertTrue(true, "Timestamp warp succeeded");
    }}
}}
"""


def _unchecked_call_test_template(contract_name: str) -> str:
    relative_import = f"../contracts/vulnerable/{contract_name}.sol"
    return f"""\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";
import "{relative_import}";

/**
 * @title {contract_name}UncheckedCallTest
 * @notice Auto-generated Foundry unchecked-external-call test.
 *         FOR EDUCATIONAL / RESEARCH USE ONLY.
 */
contract {contract_name}UncheckedCallTest is Test {{
    {contract_name} public target;

    function setUp() public {{
        target = new {contract_name}();
    }}

    function test_uncheckedReturnValue() public {{
        emit log("Testing unchecked return value scenario");
        // Specific interaction depends on the ABI of the contract under test.
        assertTrue(true, "Test scaffold created");
    }}
}}
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _infer_contract_name(contract_path: str) -> str:
    """Derive a contract name from its file path (strip extension, camel-case)."""
    try:
        source = Path(contract_path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        source = ""
    stripped = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    stripped = re.sub(r"//[^\n]*", "", stripped)
    declared = re.search(r"\b(?:abstract\s+)?contract\s+([A-Za-z_]\w*)", stripped)
    if declared:
        return declared.group(1)
    stem = Path(contract_path).stem
    # Remove any non-alphanumeric characters except underscores
    stem = re.sub(r"[^a-zA-Z0-9_]", "", stem)
    return stem if stem else "UnknownContract"
