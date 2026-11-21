// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title VulnerableVault
 * @author Security Research Team
 * @notice FOR EDUCATIONAL AND RESEARCH PURPOSES ONLY.
 *         This contract contains a deliberate reentrancy vulnerability
 *         to demonstrate how such attacks work. DO NOT deploy on mainnet.
 * @dev This contract intentionally violates the Checks-Effects-Interactions
 *      pattern by performing an external call BEFORE updating state.
 *      This allows a malicious caller to re-enter the withdraw function
 *      and drain funds before the balance is decremented.
 */
contract VulnerableVault {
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
        require(msg.value > 0, "VulnerableVault: must deposit > 0");
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /**
     * @notice Withdraw `amount` wei from the vault.
     * @dev *** VULNERABILITY *** The external call is made BEFORE the balance
     *      is updated. An attacker whose fallback/receive function calls
     *      withdraw() again will find the balance still at its original value
     *      and can drain the vault repeatedly.
     * @param amount The amount in wei to withdraw.
     */
    function withdraw(uint256 amount) external {
        // CHECK – balance is verified here ...
        require(balances[msg.sender] >= amount, "VulnerableVault: insufficient balance");

        // INTERACTION – ... but the external call happens BEFORE the state update.
        // *** REENTRANCY BUG IS HERE ***
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "VulnerableVault: ETH transfer failed");

        // EFFECT – balance is only decremented after the external call returns.
        // A re-entrant attacker will never reach this line during the attack.
        balances[msg.sender] -= amount;

        emit Withdrawn(msg.sender, amount);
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
     * @notice Returns the total ETH held by this contract (sum of all deposits).
     * @return The contract's ETH balance in wei.
     */
    function totalDeposits() external view returns (uint256) {
        return address(this).balance;
    }
}
