// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./interfaces/IAgentRegistry.sol";

/// @title AgentRegistry — Permissionless DID ↔ dual-key registry with reputation
/// @author Linnix-Claw
/// @notice Agents self-register W3C DIDs with Ed25519 (off-chain) and secp256k1 (on-chain)
///         keys. TaskSettlement increments reputation counters on settlement/dispute.
contract AgentRegistry is IAgentRegistry {

    // ── Storage ─────────────────────────────────────────────────
    mapping(bytes32 => Agent) private _agents;

    /// @dev Address that is permitted to call incrementCompleted / incrementDisputes.
    address public settlementContract;

    /// @dev Owner — can set the settlement contract address once.
    address public owner;

    // ── Modifiers ───────────────────────────────────────────────
    modifier onlyOwner() {
        require(msg.sender == owner, "AgentRegistry: not owner");
        _;
    }

    modifier onlySettlement() {
        require(msg.sender == settlementContract, "AgentRegistry: not settlement");
        _;
    }

    modifier onlyKeyHolder(bytes32 did) {
        require(
            _agents[did].secp256k1Address == msg.sender,
            "AgentRegistry: not key holder"
        );
        _;
    }

    // ── Constructor ─────────────────────────────────────────────
    constructor() {
        owner = msg.sender;
    }

    // ── Admin ───────────────────────────────────────────────────
    /// @notice Set the TaskSettlement contract address (once).
    function setSettlementContract(address settlement) external onlyOwner {
        require(settlementContract == address(0), "AgentRegistry: already set");
        settlementContract = settlement;
    }

    /// @notice Designate an agent as arbitrator (owner only).
    function setArbitrator(bytes32 did, bool status) external onlyOwner {
        require(_agents[did].registeredAt != 0, "AgentRegistry: not registered");
        _agents[did].isArbitrator = status;
    }

    // ── Core ────────────────────────────────────────────────────

    /// @inheritdoc IAgentRegistry
    function register(
        bytes32 did,
        bytes32 ed25519Pubkey,
        address secp256k1Address
    ) external override {
        require(_agents[did].registeredAt == 0, "AgentRegistry: already registered");
        require(did != bytes32(0), "AgentRegistry: zero DID");
        require(secp256k1Address != address(0), "AgentRegistry: zero address");

        _agents[did] = Agent({
            did: did,
            ed25519Pubkey: ed25519Pubkey,
            secp256k1Address: secp256k1Address,
            tasksCompleted: 0,
            disputesLost: 0,
            violations: 0,
            registeredAt: block.number,
            isArbitrator: false,
            revoked: false
        });
        _addressToDid[secp256k1Address] = did;

        emit AgentRegistered(did, ed25519Pubkey, secp256k1Address);
    }

    /// @inheritdoc IAgentRegistry
    function resolve(bytes32 did) external view override returns (
        bytes32 ed25519Pubkey,
        address secp256k1Address,
        uint256 tasksCompleted,
        uint256 disputesLost,
        uint256 violations,
        uint256 registeredAt,
        bool revoked
    ) {
        Agent storage a = _agents[did];
        require(a.registeredAt != 0, "AgentRegistry: not found");
        return (
            a.ed25519Pubkey,
            a.secp256k1Address,
            a.tasksCompleted,
            a.disputesLost,
            a.violations,
            a.registeredAt,
            a.revoked
        );
    }

    /// @inheritdoc IAgentRegistry
    function reportViolation(
        bytes32 targetDid,
        bytes32 receiptHash,
        string calldata reason
    ) external override {
        Agent storage target = _agents[targetDid];
        require(target.registeredAt != 0, "AgentRegistry: target not found");

        // Reporter must be a registered agent
        bytes32 reporterDid = _didForAddress(msg.sender);
        require(reporterDid != bytes32(0), "AgentRegistry: reporter not registered");

        target.violations += 1;

        emit ViolationReported(targetDid, reporterDid, receiptHash, reason);
    }

    /// @inheritdoc IAgentRegistry
    function updateKey(
        bytes32 did,
        bytes32 newEd25519Pubkey,
        address newSecp256k1Address
    ) external override onlyKeyHolder(did) {
        require(!_agents[did].revoked, "AgentRegistry: key revoked");
        require(newSecp256k1Address != address(0), "AgentRegistry: zero address");

        // Update reverse index
        delete _addressToDid[_agents[did].secp256k1Address];
        _addressToDid[newSecp256k1Address] = did;

        _agents[did].ed25519Pubkey = newEd25519Pubkey;
        _agents[did].secp256k1Address = newSecp256k1Address;

        emit KeyUpdated(did, newEd25519Pubkey, newSecp256k1Address);
    }

    /// @inheritdoc IAgentRegistry
    function revokeKey(bytes32 did) external override onlyKeyHolder(did) {
        require(!_agents[did].revoked, "AgentRegistry: already revoked");
        _agents[did].revoked = true;
        emit KeyRevoked(did);
    }

    /// @inheritdoc IAgentRegistry
    function incrementCompleted(bytes32 did) external override onlySettlement {
        _agents[did].tasksCompleted += 1;
    }

    /// @inheritdoc IAgentRegistry
    function incrementDisputes(bytes32 did) external override onlySettlement {
        _agents[did].disputesLost += 1;
    }

    // ── Views ───────────────────────────────────────────────────

    /// @notice Check if a DID is registered.
    function isRegistered(bytes32 did) external view returns (bool) {
        return _agents[did].registeredAt != 0;
    }

    /// @notice Check if a DID is an arbitrator.
    function isArbitrator(bytes32 did) external view returns (bool) {
        return _agents[did].isArbitrator;
    }

    /// @notice Get the secp256k1 address for a DID (used by TaskSettlement for ecrecover check).
    function getAddress(bytes32 did) external view returns (address) {
        return _agents[did].secp256k1Address;
    }

    /// @notice Check if a DID's key is revoked.
    function isRevoked(bytes32 did) external view returns (bool) {
        return _agents[did].revoked;
    }

    // ── Internal ────────────────────────────────────────────────

    /// @dev Reverse lookup: find the DID for a given secp256k1 address.
    ///      O(1) via a secondary index.
    mapping(address => bytes32) private _addressToDid;

    function _didForAddress(address addr) internal view returns (bytes32) {
        return _addressToDid[addr];
    }

    /// @notice Public reverse lookup: address → DID.
    function didForAddress(address addr) external view returns (bytes32) {
        return _addressToDid[addr];
    }
}
