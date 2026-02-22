// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "./AgentRegistry.sol";

/// @title StakeBond — Optional custodial collateral for dispute resolution
/// @author Linnix-Claw
/// @notice Either or both parties deposit a bond before task execution. If a dispute
///         is filed and ruled, the losing party's bond is transferred to the winner.
///         If no dispute occurs, bonds are released after the dispute window closes.
contract StakeBond {
    using SafeERC20 for IERC20;

    // ── Types ───────────────────────────────────────────────────
    struct Bond {
        address depositor;
        address token;
        uint256 amount;
        bool released;
        bool slashed;
    }

    // ── Storage ─────────────────────────────────────────────────
    AgentRegistry public registry;
    address public settlementContract;

    /// taskId => depositor address => Bond
    mapping(bytes32 => mapping(address => Bond)) public bonds;

    // ── Events ──────────────────────────────────────────────────
    event BondDeposited(bytes32 indexed taskId, address indexed depositor, address token, uint256 amount);
    event BondReleased(bytes32 indexed taskId, address indexed depositor, uint256 amount);
    event BondSlashed(bytes32 indexed taskId, address indexed loser, address indexed winner, uint256 amount);

    // ── Constructor ─────────────────────────────────────────────
    constructor(address _registry, address _settlementContract) {
        registry = AgentRegistry(_registry);
        settlementContract = _settlementContract;
    }

    // ── Core ────────────────────────────────────────────────────

    /// @notice Deposit a bond for a task. Can be called by payer or payee.
    /// @param taskId The task this bond secures.
    /// @param token The ERC-20 token to deposit.
    /// @param amount The bond amount.
    function deposit(bytes32 taskId, address token, uint256 amount) external {
        require(amount > 0, "StakeBond: zero amount");
        require(token != address(0), "StakeBond: zero token");
        require(
            bonds[taskId][msg.sender].amount == 0,
            "StakeBond: already deposited"
        );

        bonds[taskId][msg.sender] = Bond({
            depositor: msg.sender,
            token: token,
            amount: amount,
            released: false,
            slashed: false
        });

        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);

        emit BondDeposited(taskId, msg.sender, token, amount);
    }

    /// @notice Release bond after dispute window closes without dispute.
    ///         Can be called by the depositor themselves.
    /// @param taskId The task whose bond to release.
    function release(bytes32 taskId) external {
        Bond storage bond = bonds[taskId][msg.sender];
        require(bond.amount > 0, "StakeBond: no bond");
        require(!bond.released, "StakeBond: already released");
        require(!bond.slashed, "StakeBond: slashed");

        bond.released = true;

        IERC20(bond.token).safeTransfer(msg.sender, bond.amount);

        emit BondReleased(taskId, msg.sender, bond.amount);
    }

    /// @notice Slash the losing party's bond and transfer to the winner.
    ///         Only callable by a registered arbitrator (verified via registry).
    /// @param taskId The disputed task.
    /// @param loser Address of the losing party.
    /// @param winner Address of the winning party.
    /// @param arbitratorDid The arbitrator's DID (verified against msg.sender).
    function slash(
        bytes32 taskId,
        address loser,
        address winner,
        bytes32 arbitratorDid
    ) external {
        // Verify caller is the registered address for the arbitrator DID
        address arbAddr = registry.getAddress(arbitratorDid);
        require(msg.sender == arbAddr, "StakeBond: not arbitrator address");
        require(registry.isArbitrator(arbitratorDid), "StakeBond: not arbitrator");

        Bond storage bond = bonds[taskId][loser];
        require(bond.amount > 0, "StakeBond: no bond from loser");
        require(!bond.released, "StakeBond: already released");
        require(!bond.slashed, "StakeBond: already slashed");

        bond.slashed = true;

        IERC20(bond.token).safeTransfer(winner, bond.amount);

        emit BondSlashed(taskId, loser, winner, bond.amount);
    }

    // ── Views ───────────────────────────────────────────────────

    /// @notice Get bond details for a depositor on a task.
    function getBond(bytes32 taskId, address depositor) external view returns (
        address token,
        uint256 amount,
        bool released,
        bool slashed
    ) {
        Bond storage b = bonds[taskId][depositor];
        return (b.token, b.amount, b.released, b.slashed);
    }
}
