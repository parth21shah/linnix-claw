// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ITaskSettlement — Non-custodial conditional payment via kernel receipts
/// @notice Facilitates peer-to-peer ERC-20 transfers conditioned on secp256k1-signed
///         execution receipts from Linnix-Claw BPF LSM.
interface ITaskSettlement {
    enum TaskStatus {
        Created,    // Payer approved spend, awaiting receipt
        Settled,    // Receipt verified, funds transferred
        Refunded,   // Deadline passed, payer reclaimed
        Disputed,   // Dispute opened, settlement paused
        Resolved    // Dispute resolved by arbitrator
    }

    struct Task {
        bytes32 taskId;
        bytes32 payeeDid;
        address payer;
        uint48 deadline;            // Block number (uint48 = ~8.9M years at 1s blocks)
        uint48 disputeDeadline;     // Block number
        TaskStatus status;          // uint8 — packs into same slot as payer+deadlines
        address token;
        uint128 maxAmount;          // Sufficient for any stablecoin (max ~3.4e38)
        uint128 actualAmount;       // Packs with maxAmount in one slot
    }

    // ── Core ────────────────────────────────────────────────────
    function createTask(
        bytes32 taskId,
        bytes32 payeeDid,
        address token,
        uint256 maxAmount,
        uint256 deadlineBlocks
    ) external;

    function submitReceipt(
        bytes32 taskId,
        uint256 actualAmount,
        bytes calldata receipt,
        bytes calldata signature
    ) external;

    function refund(bytes32 taskId) external;

    function dispute(bytes32 taskId, string calldata reason) external;

    function resolveDispute(bytes32 taskId, bool payeeWins, string calldata ruling) external;

    // ── Events ──────────────────────────────────────────────────
    event TaskCreated(bytes32 indexed taskId, address indexed payer, bytes32 payeeDid, address token, uint256 maxAmount, uint256 deadline);
    event TaskSettled(bytes32 indexed taskId, uint256 actualAmount, bytes32 receiptHash);
    event TaskRefunded(bytes32 indexed taskId, address indexed payer);
    event TaskDisputed(bytes32 indexed taskId, address indexed disputer, string reason);
    event TaskResolved(bytes32 indexed taskId, bool payeeWins, string ruling);
}
