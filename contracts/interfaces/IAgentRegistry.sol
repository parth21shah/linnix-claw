// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IAgentRegistry — Permissionless DID ↔ key registry with reputation
/// @notice Agents self-register W3C DIDs + dual public keys (Ed25519 off-chain, secp256k1 on-chain).
interface IAgentRegistry {
    struct Agent {
        bytes32 did;
        bytes32 ed25519Pubkey;      // Off-chain receipt verification
        address secp256k1Address;   // On-chain ecrecover verification
        uint256 tasksCompleted;
        uint256 disputesLost;
        uint256 violations;
        uint256 registeredAt;
        bool isArbitrator;
        bool revoked;
    }

    // ── Core ────────────────────────────────────────────────────
    function register(bytes32 did, bytes32 ed25519Pubkey, address secp256k1Address) external;
    function resolve(bytes32 did) external view returns (
        bytes32 ed25519Pubkey,
        address secp256k1Address,
        uint256 tasksCompleted,
        uint256 disputesLost,
        uint256 violations,
        uint256 registeredAt,
        bool revoked
    );
    function reportViolation(bytes32 targetDid, bytes32 receiptHash, string calldata reason) external;
    function updateKey(bytes32 did, bytes32 newEd25519Pubkey, address newSecp256k1Address) external;
    function revokeKey(bytes32 did) external;

    // ── Called by TaskSettlement ─────────────────────────────────
    function incrementCompleted(bytes32 did) external;
    function incrementDisputes(bytes32 did) external;

    // ── Events ──────────────────────────────────────────────────
    event AgentRegistered(bytes32 indexed did, bytes32 ed25519Pubkey, address secp256k1Address);
    event ViolationReported(bytes32 indexed targetDid, bytes32 indexed reporterDid, bytes32 receiptHash, string reason);
    event KeyUpdated(bytes32 indexed did, bytes32 newEd25519Pubkey, address newSecp256k1Address);
    event KeyRevoked(bytes32 indexed did);
}
