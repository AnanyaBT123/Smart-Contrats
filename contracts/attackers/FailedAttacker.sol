// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

// FOR EDUCATIONAL/RESEARCH USE IN LOCAL BLOCKCHAIN ONLY

/**
 * @title ISecureVault
 * @dev Minimal interface for interacting with SecureVault / SecureVaultGuard.
 */
interface ISecureVault {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function getBalance(address account) external view returns (uint256);
}

/**
 * @title FailedAttacker
 * @author Security Research Team
 * @notice Demonstrates why a reentrancy attack FAILS against SecureVault
 *         (and SecureVaultGuard). FOR EDUCATIONAL/RESEARCH USE IN LOCAL BLOCKCHAIN ONLY.
 *
 * @dev WHY THIS ATTACK FAILS:
 *
 *      Against SecureVault (Checks-Effects-Interactions):
 *      ---------------------------------------------------
 *      SecureVault updates `balances[msg.sender] -= amount` BEFORE making the
 *      external ETH transfer. When receive() is triggered and calls withdraw()
 *      again, the balance is already 0. The CHECK `require(balances[msg.sender]
 *      >= amount)` fails and the reentrant call reverts. The original
 *      transaction may also revert (depending on gas), and the attacker gains
 *      nothing.
 *
 *      Against SecureVaultGuard (ReentrancyGuard mutex):
 *      ---------------------------------------------------
 *      SecureVaultGuard sets `_status = ENTERED` before any state changes.
 *      When receive() triggers and calls withdraw() again, the modifier checks
 *      `_status != ENTERED` which is false, and the call immediately reverts
 *      with "reentrant call". The mutex makes it structurally impossible to
 *      re-enter, regardless of state ordering.
 *
 *      In both cases, attackCount stays at 0 and no extra ETH is drained.
 */
contract FailedAttacker {
    /// @notice The secure vault being targeted (attack will fail)
    ISecureVault public immutable vault;

    /// @notice Number of successful reentrant calls – will remain 0
    uint256 public attackCount;

    /// @notice Records whether the attack attempt reverted
    bool public attackReverted;

    /// @dev Maximum reentrant calls attempted before giving up
    uint256 private constant MAX_REENTRANT_CALLS = 10;

    /// @dev Stored attack amount
    uint256 private _attackAmount;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event AttackAttempted(address indexed vault, uint256 depositAmount);
    event ReentrantCallAttempted(uint256 indexed callNumber, bool success);
    event AttackResult(bool reverted, uint256 successfulCalls, uint256 balance);

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    /**
     * @param vaultAddress Address of the SecureVault or SecureVaultGuard to attack.
     */
    constructor(address vaultAddress) {
        require(vaultAddress != address(0), "FailedAttacker: zero address");
        vault = ISecureVault(vaultAddress);
    }

    // -------------------------------------------------------------------------
    // Attack Logic (will fail)
    // -------------------------------------------------------------------------

    /**
     * @notice Attempt the reentrancy attack – this will fail against a secure vault.
     * @dev Deposits ETH, then calls withdraw(). The receive() callback attempts
     *      re-entry but the secure vault's protections prevent it. The result is
     *      logged via attackReverted and attackCount (which stays 0).
     */
    function attack() external payable {
        require(msg.value > 0, "FailedAttacker: send ETH to attack");

        attackCount = 0;
        attackReverted = false;
        _attackAmount = msg.value;

        vault.deposit{value: msg.value}();

        emit AttackAttempted(address(vault), msg.value);

        // This withdraw call will trigger receive(), which will attempt re-entry.
        // The secure vault's protections cause the reentrant call to revert.
        // Depending on the vault implementation, the outer call may also revert.
        (bool success, ) = address(vault).call(
            abi.encodeWithSelector(ISecureVault.withdraw.selector, _attackAmount)
        );

        if (!success) {
            attackReverted = true;
        }

        emit AttackResult(attackReverted, attackCount, address(this).balance);
    }

    /**
     * @notice Fallback triggered when the vault attempts to send ETH.
     * @dev Attempts to re-enter withdraw() on the secure vault.
     *      Against SecureVault (CEI): the balance is already 0, so the
     *        require inside withdraw() reverts the reentrant call.
     *      Against SecureVaultGuard: the mutex is locked, so the modifier
     *        reverts the reentrant call immediately.
     *      Either way, attackCount is never incremented successfully.
     */
    receive() external payable {
        uint256 vaultBalance = address(vault).balance;

        if (attackCount < MAX_REENTRANT_CALLS && vaultBalance >= _attackAmount) {
            // Attempt reentry – expected to fail
            (bool success, ) = address(vault).call(
                abi.encodeWithSelector(ISecureVault.withdraw.selector, _attackAmount)
            );
            // success will be false; attackCount is NOT incremented on failure
            emit ReentrantCallAttempted(attackCount, success);
            if (success) {
                // This branch should never be reached against a secure vault
                attackCount++;
            }
        }
    }

    // -------------------------------------------------------------------------
    // View Helpers
    // -------------------------------------------------------------------------

    /**
     * @notice Returns this contract's current ETH balance.
     * @return ETH balance in wei.
     */
    function getAttackerBalance() external view returns (uint256) {
        return address(this).balance;
    }

    /**
     * @notice Returns attack statistics.
     * @return count  Number of SUCCESSFUL reentrant calls (expected: 0).
     * @return balance  ETH held by this contract (expected: same as deposited or 0).
     */
    function getAttackStats() external view returns (uint256 count, uint256 balance) {
        count = attackCount;
        balance = address(this).balance;
    }
}
