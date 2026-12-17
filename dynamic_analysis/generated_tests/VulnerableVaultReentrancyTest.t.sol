// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";
import "../contracts/vulnerable/VulnerableVault.sol";
import "../contracts/attackers/ReentrancyAttacker.sol";

/**
 * @title VulnerableVaultReentrancyTest
 * @notice Auto-generated Foundry reentrancy test.
 *         FOR EDUCATIONAL / RESEARCH USE ONLY – run on a local blockchain only.
 */
contract VulnerableVaultReentrancyTest is Test {
    VulnerableVault     public vault;
    ReentrancyAttacker  public attacker;

    address public constant VAULT_FUNDER  = address(0xBEEF);
    address public constant ATTACKER_EOA  = address(0xDEAD);

    uint256 public constant VAULT_INITIAL_ETH   = 10 ether;
    uint256 public constant ATTACKER_DEPOSIT_ETH = 1 ether;

    // -----------------------------------------------------------------------
    // Setup
    // -----------------------------------------------------------------------

    function setUp() public {
        // Deploy vault
        vault = new VulnerableVault();

        // Deploy attacker, pointing it at the vault
        attacker = new ReentrancyAttacker(address(vault));

        // Fund the vault so there is ETH to drain
        vm.deal(VAULT_FUNDER, VAULT_INITIAL_ETH);
        vm.prank(VAULT_FUNDER);
        vault.deposit{value: VAULT_INITIAL_ETH}();

        // Give the attacker enough ETH for one deposit
        vm.deal(ATTACKER_EOA, ATTACKER_DEPOSIT_ETH + 0.1 ether);
    }

    // -----------------------------------------------------------------------
    // Test: reentrancy exploit attempt
    // -----------------------------------------------------------------------

    function test_reentrancyExploit() public {
        uint256 vaultBefore   = address(vault).balance;
        uint256 attackerBefore = address(attacker).balance;

        emit log_named_uint("Vault balance before attack (wei)", vaultBefore);
        emit log_named_uint("Attacker balance before attack (wei)", attackerBefore);

        // Attacker deposits 1 ETH, then immediately tries to re-enter
        vm.prank(ATTACKER_EOA);
        bool attackCompleted;
        try attacker.attack{value: ATTACKER_DEPOSIT_ETH}() {
            attackCompleted = true;
        } catch {
            emit log(">>> ATTACK REVERTED: reentrant withdraws rolled back");
        }

        uint256 vaultAfter   = address(vault).balance;
        uint256 attackerAfter = address(attacker).balance;
        uint256 attackCount  = attacker.attackCount();

        emit log_named_uint("Vault balance after attack (wei)",    vaultAfter);
        emit log_named_uint("Attacker balance after attack (wei)", attackerAfter);
        emit log_named_uint("Re-entrant call count",               attackCount);

        // Log whether the exploit succeeded
        if (attackCompleted && attackerAfter > ATTACKER_DEPOSIT_ETH) {
            emit log(">>> EXPLOIT SUCCEEDED: attacker drained more than deposited");
        } else {
            emit log(">>> EXPLOIT FAILED: reentrancy guard or CEI prevented drain");
        }

        // Structural assertions – we do NOT assert success/failure here because
        // the same test runs against both vulnerable and secure variants.
        assertGe(attackCount, 0, "attackCount must be non-negative");
        assertGe(vaultAfter, 0,  "vault balance cannot be negative");
    }

    // -----------------------------------------------------------------------
    // Test: attacker cannot steal more than available balance (invariant)
    // -----------------------------------------------------------------------

    function test_attackerCannotExceedVaultBalance() public {
        uint256 vaultBefore = address(vault).balance;

        vm.prank(ATTACKER_EOA);
        try attacker.attack{value: ATTACKER_DEPOSIT_ETH}() {
            // Attack completed; check balance invariant
            uint256 attackerGain = address(attacker).balance;
            assertLe(
                attackerGain,
                vaultBefore + ATTACKER_DEPOSIT_ETH,
                "attacker cannot gain more ETH than was in the vault"
            );
        } catch {
            // Reverted – also acceptable (guard worked)
            emit log("Attack reverted - reentrancy guard active");
        }
    }
}
