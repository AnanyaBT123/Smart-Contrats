// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title SecureVaultGuard
 * @author Security Research Team
 * @notice A secure Ether vault that uses a custom inline ReentrancyGuard
 *         modifier to prevent reentrancy attacks.
 * @dev This contract demonstrates a mutex-based reentrancy guard equivalent
 *      to OpenZeppelin's ReentrancyGuard, but implemented without any external
 *      imports so the file is fully self-contained and auditable in isolation.
 *
 *      The guard works by setting a flag (_status) to ENTERED (2) at the start
 *      of a guarded function and resetting it to NOT_ENTERED (1) at the end.
 *      Any reentrant call will find the flag already set to ENTERED and revert.
 *
 *      Note: CEI is still respected in addition to the guard – defense in depth.
 */
contract SecureVaultGuard {
    // -------------------------------------------------------------------------
    // Reentrancy Guard (inline, no imports)
    // -------------------------------------------------------------------------

    /// @dev Status flag values – using 1/2 instead of 0/1 to avoid cold-storage
    ///      gas penalties on first write (Solidity zero-initialises storage).
    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;

    /// @dev Current reentrancy status; initialised to NOT_ENTERED.
    uint256 private _status;

    constructor() {
        _status = _NOT_ENTERED;
    }

    /**
     * @dev Prevents a contract from calling itself, directly or indirectly.
     *      Calling a `nonReentrant` function from another `nonReentrant`
     *      function is not supported.
     */
    modifier nonReentrant() {
        require(_status != _ENTERED, "SecureVaultGuard: reentrant call");
        _status = _ENTERED;
        _;
        _status = _NOT_ENTERED;
    }

    // -------------------------------------------------------------------------
    // Vault State
    // -------------------------------------------------------------------------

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
        require(msg.value > 0, "SecureVaultGuard: must deposit > 0");
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /**
     * @notice Withdraw `amount` wei from the vault.
     * @dev Protected by the nonReentrant modifier. Even if an attacker's
     *      receive() callback attempts to call withdraw() again, the _status
     *      flag will be ENTERED and the call will revert immediately.
     *      CEI pattern is also followed as a secondary layer of defence.
     * @param amount The amount in wei to withdraw.
     */
    function withdraw(uint256 amount) external nonReentrant {
        // 1. CHECK
        require(balances[msg.sender] >= amount, "SecureVaultGuard: insufficient balance");

        // 2. EFFECT – state updated before the external call (CEI + guard)
        balances[msg.sender] -= amount;

        emit Withdrawn(msg.sender, amount);

        // 3. INTERACT
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "SecureVaultGuard: ETH transfer failed");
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
