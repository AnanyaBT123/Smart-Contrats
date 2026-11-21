// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title TimestampDependency
 * @author Security Research Team
 * @notice A lottery-style contract that demonstrates the TIMESTAMP DEPENDENCY
 *         vulnerability (SWC-116).
 * @dev *** VULNERABILITY ***
 *      This contract uses `block.timestamp` as a source of randomness and as
 *      the decisive factor in determining lottery winners. This is insecure
 *      because:
 *
 *      1. Miner / validator manipulation: Block proposers can adjust
 *         `block.timestamp` by a small margin (historically up to ~15 seconds
 *         on PoW Ethereum, narrower on PoS but still non-zero) to influence
 *         whether the winning condition is met in their favour.
 *
 *      2. Predictability: The timestamp of a future block is partially
 *         predictable, allowing an attacker to time their transaction to land
 *         in a block with a favourable timestamp.
 *
 *      3. Front-running synergy: Once a winning timestamp window is known,
 *         an attacker can submit a high-gas transaction to guarantee inclusion.
 *
 *      Secure alternatives include commit-reveal schemes, Chainlink VRF, or
 *      other verifiable random functions that cannot be manipulated by block
 *      proposers.
 *
 *      FOR EDUCATIONAL AND RESEARCH PURPOSES ONLY.
 */
contract TimestampDependency {
    // -------------------------------------------------------------------------
    // State
    // -------------------------------------------------------------------------

    /// @notice Owner who deployed the contract and can reset the lottery
    address public owner;

    /// @notice Ticket price in wei (0.01 ETH)
    uint256 public constant TICKET_PRICE = 0.01 ether;

    /// @notice Duration of one lottery round in seconds (1 hour)
    uint256 public constant ROUND_DURATION = 1 hours;

    /// @notice Timestamp when the current round started
    uint256 public roundStartTime;

    /// @notice Current round number
    uint256 public roundNumber;

    /// @notice Address of the last winner
    address public lastWinner;

    /// @notice Prize won in the last round
    uint256 public lastPrize;

    /// @notice List of participants in the current round
    address[] public participants;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event TicketPurchased(address indexed buyer, uint256 timestamp);
    event LotteryWon(address indexed winner, uint256 prize, uint256 winningTimestamp);
    event RoundReset(uint256 indexed roundNumber, uint256 startTime);

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    constructor() {
        owner = msg.sender;
        roundStartTime = block.timestamp;
        roundNumber = 1;
        emit RoundReset(roundNumber, roundStartTime);
    }

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyOwner() {
        require(msg.sender == owner, "TimestampDependency: not owner");
        _;
    }

    // -------------------------------------------------------------------------
    // Core Lottery Functions
    // -------------------------------------------------------------------------

    /**
     * @notice Buy a lottery ticket for the current round.
     * @dev Requires exactly TICKET_PRICE wei. The purchase timestamp is logged
     *      and will be compared against block.timestamp in pickWinner().
     */
    function buyTicket() external payable {
        require(msg.value == TICKET_PRICE, "TimestampDependency: wrong ticket price");
        require(
            block.timestamp < roundStartTime + ROUND_DURATION,
            "TimestampDependency: round has ended, call pickWinner"
        );

        participants.push(msg.sender);
        emit TicketPurchased(msg.sender, block.timestamp);
    }

    /**
     * @notice Pick a winner after the round duration has elapsed.
     * @dev *** TIMESTAMP DEPENDENCY VULNERABILITY ***
     *      The winner index is computed as:
     *          index = block.timestamp % participants.length
     *      A miner/validator who wants to win can adjust the block timestamp
     *      so that `block.timestamp % participants.length` resolves to their
     *      own index in the participants array.
     *
     *      Additionally, the check `block.timestamp >= roundStartTime + ROUND_DURATION`
     *      can be gamed: a validator can delay or accelerate block production to
     *      ensure they are the ones to include the winning transaction.
     */
    function pickWinner() external {
        require(participants.length > 0, "TimestampDependency: no participants");
        require(
            block.timestamp >= roundStartTime + ROUND_DURATION,
            "TimestampDependency: round not over yet"
        );

        // *** VULNERABILITY: block.timestamp used as pseudo-random seed ***
        uint256 winningIndex = block.timestamp % participants.length;
        address winner = participants[winningIndex];

        uint256 prize = address(this).balance;
        lastWinner = winner;
        lastPrize = prize;

        // Reset for next round BEFORE transferring (CEI respected here, but
        // the timestamp randomness issue is the primary vulnerability)
        delete participants;
        roundNumber++;
        roundStartTime = block.timestamp;

        emit LotteryWon(winner, prize, block.timestamp);
        emit RoundReset(roundNumber, roundStartTime);

        (bool ok, ) = winner.call{value: prize}("");
        require(ok, "TimestampDependency: prize transfer failed");
    }

    /**
     * @notice Emergency reset by the owner (e.g., if the round is stuck).
     * @dev Refunds all current participants before resetting.
     */
    function emergencyReset() external onlyOwner {
        for (uint256 i = 0; i < participants.length; i++) {
            (bool ok, ) = participants[i].call{value: TICKET_PRICE}("");
            // Silently ignore failed refunds to prevent griefing
            (ok); // suppress unused variable warning
        }
        delete participants;
        roundNumber++;
        roundStartTime = block.timestamp;
        emit RoundReset(roundNumber, roundStartTime);
    }

    // -------------------------------------------------------------------------
    // View Functions
    // -------------------------------------------------------------------------

    /**
     * @notice Returns the number of participants in the current round.
     */
    function participantCount() external view returns (uint256) {
        return participants.length;
    }

    /**
     * @notice Returns the time remaining in the current round (in seconds).
     *         Returns 0 if the round has already ended.
     */
    function timeRemaining() external view returns (uint256) {
        uint256 endTime = roundStartTime + ROUND_DURATION;
        if (block.timestamp >= endTime) return 0;
        return endTime - block.timestamp;
    }

    /**
     * @notice Returns the current prize pool.
     */
    function prizePool() external view returns (uint256) {
        return address(this).balance;
    }
}
