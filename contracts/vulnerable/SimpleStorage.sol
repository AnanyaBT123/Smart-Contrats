// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title SimpleStorage
 * @author Security Research Team
 * @notice A minimal, vulnerability-free storage contract used as a benign
 *         baseline sample in the security research dataset.
 * @dev Intentionally simple. Stores a single uint256 value and allows
 *      anyone to read it. No access control, no ETH, no external calls –
 *      and therefore no reentrancy, integer overflow (Solidity 0.8+), or
 *      timestamp dependency vulnerabilities.
 */
contract SimpleStorage {
    /// @dev The stored value
    uint256 private _storedValue;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    /// @notice Emitted when the stored value changes
    event ValueStored(address indexed setter, uint256 newValue);

    // -------------------------------------------------------------------------
    // External / Public Functions
    // -------------------------------------------------------------------------

    /**
     * @notice Store a new value.
     * @param value The uint256 value to store.
     */
    function store(uint256 value) external {
        _storedValue = value;
        emit ValueStored(msg.sender, value);
    }

    /**
     * @notice Retrieve the currently stored value.
     * @return The stored uint256 value.
     */
    function retrieve() external view returns (uint256) {
        return _storedValue;
    }
}
