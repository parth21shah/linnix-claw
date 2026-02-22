// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "./interfaces/ITaskSettlement.sol";
import "./AgentRegistry.sol";

/// @title TaskSettlement — Non-custodial conditional payment via kernel receipts
/// @author Linnix-Claw
/// @notice Facilitates direct peer-to-peer ERC-20 transfers conditioned on
///         secp256k1-signed execution receipts from Linnix-Claw BPF LSM.
///         The contract NEVER holds task payment funds (non-custodial).
contract TaskSettlement is ITaskSettlement {
    using SafeERC20 for IERC20;

    // ── Constants ───────────────────────────────────────────────
    uint256 public constant DISPUTE_WINDOW = 1000; // ~30 min on L2 (2s blocks)

    // ── EIP-712 Domain ──────────────────────────────────────────
    bytes32 public constant DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 public constant RECEIPT_TYPEHASH = keccak256(
        "Receipt(bytes32 taskId,uint256 actualAmount,bytes32 receiptHash)"
    );
    bytes32 public immutable DOMAIN_SEPARATOR;

    // ── Storage ─────────────────────────────────────────────────
    AgentRegistry public registry;
    mapping(bytes32 => Task) internal _tasks;

    // ── Constructor ─────────────────────────────────────────────
    constructor(address _registry) {
        registry = AgentRegistry(_registry);
        DOMAIN_SEPARATOR = keccak256(abi.encode(
            DOMAIN_TYPEHASH,
            keccak256("Linnix-Claw"),
            keccak256("0.1.0"),
            block.chainid,
            address(this)
        ));
    }

    // ── Core ────────────────────────────────────────────────────

    /// @inheritdoc ITaskSettlement
    function createTask(
        bytes32 taskId,
        bytes32 payeeDid,
        address token,
        uint256 maxAmount,
        uint256 deadlineBlocks
    ) external override {
        require(_tasks[taskId].deadline == 0, "TaskSettlement: task exists");
        require(taskId != bytes32(0), "TaskSettlement: zero taskId");
        require(maxAmount > 0, "TaskSettlement: zero amount");
        require(deadlineBlocks > 0, "TaskSettlement: zero deadline");
        require(token != address(0), "TaskSettlement: zero token");

        // Verify payee is registered and not revoked
        (,,,,,, bool revoked) = registry.resolve(payeeDid);
        require(!revoked, "TaskSettlement: payee revoked");

        // Verify payer has sufficient allowance
        uint256 allowance = IERC20(token).allowance(msg.sender, address(this));
        require(allowance >= maxAmount, "TaskSettlement: insufficient allowance");

        uint48 deadline = uint48(block.number + deadlineBlocks);

        _tasks[taskId] = Task({
            taskId: taskId,
            payeeDid: payeeDid,
            payer: msg.sender,
            deadline: deadline,
            disputeDeadline: 0,
            status: TaskStatus.Created,
            token: token,
            maxAmount: uint128(maxAmount),
            actualAmount: 0
        });

        emit TaskCreated(taskId, msg.sender, payeeDid, token, maxAmount, deadline);
    }

    /// @inheritdoc ITaskSettlement
    function submitReceipt(
        bytes32 taskId,
        uint256 actualAmount,
        bytes calldata receipt,
        bytes calldata signature
    ) external override {
        Task storage task = _tasks[taskId];
        require(task.status == TaskStatus.Created, "TaskSettlement: wrong status");
        require(block.number < task.deadline, "TaskSettlement: deadline passed");
        require(actualAmount <= task.maxAmount, "TaskSettlement: exceeds max");

        // Verify secp256k1 signature via ecrecover
        bytes32 receiptHash = keccak256(receipt);
        bytes32 structHash = keccak256(abi.encode(
            RECEIPT_TYPEHASH,
            taskId,
            actualAmount,
            receiptHash
        ));
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01",
            DOMAIN_SEPARATOR,
            structHash
        ));

        address signer = ECDSA.recover(digest, signature);

        // Signer must be the registered secp256k1 address for the payee DID
        address payeeAddr = registry.getAddress(task.payeeDid);
        require(signer == payeeAddr, "TaskSettlement: invalid signature");

        // Transfer tokens directly from payer to payee (non-custodial)
        task.actualAmount = uint128(actualAmount);
        task.status = TaskStatus.Settled;
        task.disputeDeadline = uint48(block.number + DISPUTE_WINDOW);

        if (actualAmount > 0) {
            IERC20(task.token).safeTransferFrom(task.payer, payeeAddr, actualAmount);
        }

        // Update reputation
        registry.incrementCompleted(task.payeeDid);

        emit TaskSettled(taskId, actualAmount, receiptHash);
    }

    /// @inheritdoc ITaskSettlement
    function refund(bytes32 taskId) external override {
        Task storage task = _tasks[taskId];
        require(task.status == TaskStatus.Created, "TaskSettlement: wrong status");
        require(block.number >= task.deadline, "TaskSettlement: deadline not reached");
        require(msg.sender == task.payer, "TaskSettlement: not payer");

        task.status = TaskStatus.Refunded;

        emit TaskRefunded(taskId, task.payer);
    }

    /// @inheritdoc ITaskSettlement
    function dispute(bytes32 taskId, string calldata reason) external override {
        Task storage task = _tasks[taskId];
        require(task.status == TaskStatus.Settled, "TaskSettlement: not settled");
        require(block.number < task.disputeDeadline, "TaskSettlement: dispute window closed");

        // Either payer or payee can dispute
        address payeeAddr = registry.getAddress(task.payeeDid);
        require(
            msg.sender == task.payer || msg.sender == payeeAddr,
            "TaskSettlement: not party"
        );

        task.status = TaskStatus.Disputed;

        emit TaskDisputed(taskId, msg.sender, reason);
    }

    /// @inheritdoc ITaskSettlement
    function resolveDispute(
        bytes32 taskId,
        bool payeeWins,
        string calldata ruling
    ) external override {
        Task storage task = _tasks[taskId];
        require(task.status == TaskStatus.Disputed, "TaskSettlement: not disputed");

        // Resolve caller's DID via reverse index, verify arbitrator status
        bytes32 arbDid = registry.didForAddress(msg.sender);
        require(arbDid != bytes32(0), "TaskSettlement: caller not registered");
        require(registry.isArbitrator(arbDid), "TaskSettlement: not arbitrator");

        task.status = TaskStatus.Resolved;

        if (!payeeWins) {
            registry.incrementDisputes(task.payeeDid);
        }

        emit TaskResolved(taskId, payeeWins, ruling);
    }

    // ── Views ───────────────────────────────────────────────────

    /// @notice Get task details.
    function getTask(bytes32 taskId) external view returns (Task memory) {
        require(_tasks[taskId].deadline != 0, "TaskSettlement: not found");
        return _tasks[taskId];
    }
}
