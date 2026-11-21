// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title SecureVault
 * @author Security Research Team
 * @notice A secure Ether vault that follows the Checks-Effects-Interactions (CEI)
 *         pattern to prevent reentrancy attacks.
 * @dev This contract is the secure counterpart to VulnerableVault. The key
 *      difference is that all state changes are made BEFORE any external call,
 *      so a reentrant attacker will find a zeroed balance on the second entry
 *      and the transaction will revert.
 */
contract SecureVault {
    /// @notice Mapping of depositor addresses to their deposited balances
    mapping(address => uint256) public balances;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    /// @notice Emitted when a user deposits ETH
    event Deposited(address indexed user, uint256 amount);

    /// @notice Emitted when a user withdraws ETH
    event Withdrawn(address indexed user, uint256 amount);

    // -------------------------------------------------------------------------
    // External / Public Functions
    // -------------------------------------------------------------------------

    /**
     * @notice Deposit ETH into the vault.
     * @dev msg.value is added to the caller's balance.
     */
    function deposit() external payable {
        require(msg.value > 0, "SecureVault: must deposit > 0");
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /**
     * @notice Withdraw `amount` wei from the vault using the CEI pattern.
     * @dev Secure order of operations:
     *      1. CHECK  – verify the caller has sufficient balance.
     *      2. EFFECT – update state (zero out / reduce balance) BEFORE the call.
     *      3. INTERACT – send ETH only after state is consistent.
     *      If a reentrant call is attempted, the balance will already be 0 (or
     *      reduced) and the CHECK will cause a revert.
     * @param amount The amount in wei to withdraw.
     */
    function withdraw(uint256 amount) external {
        // 1. CHECK
        require(balances[msg.sender] >= amount, "SecureVault: insufficient balance");

        // 2. EFFECT – state updated BEFORE external call
        balances[msg.sender] -= amount;

        emit Withdrawn(msg.sender, amount);

        // 3. INTERACT – external call last; reentrancy is now harmless
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "SecureVault: ETH transfer failed");
    }

    /**
     * @notice Returns the vault balance of `account`.
     * @param account The address to query.
     * @return The balance in wei.
     */
    function getBalance(address account) external view returns (uint256) {
        return balances[account];
    }

    /**
     * @notice Returns the total ETH held by this contract.
     * @return The contract's ETH balance in wei.
     */
    function totalDeposits() external view returns (uint256) {
        return address(this).balance;
    }
}
