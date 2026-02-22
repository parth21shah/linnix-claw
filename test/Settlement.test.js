import pkg from "hardhat";
const { ethers } = pkg;
import chai from "chai";
const { expect } = chai;
import toolbox from "@nomicfoundation/hardhat-toolbox/network-helpers.js";
const { loadFixture } = toolbox;

// ── Helpers ───────────────────────────────────────────────────
function did(name) {
  return ethers.encodeBytes32String(name);
}
function ed25519Key(seed) {
  return ethers.keccak256(ethers.toUtf8Bytes("ed25519:" + seed));
}
const TASK_ID = ethers.keccak256(ethers.toUtf8Bytes("task-001"));
const TASK_ID_2 = ethers.keccak256(ethers.toUtf8Bytes("task-002"));
const USDC_DECIMALS = 6;
const ONE_DOLLAR = 1_000_000n; // 1 USDC in base units
const FIFTEEN_CENTS = 150_000n;

const RECEIPT_BYTES = ethers.toUtf8Bytes(
  JSON.stringify({ mandate_id: "mnd_001", kernel_seq: 1001 })
);

// Helper: sign an EIP-712 receipt
async function signReceipt(settlement, signer, taskId, actualAmount, receiptBytes) {
  const domain = {
    name: "Linnix-Claw",
    version: "0.1.0",
    chainId: (await ethers.provider.getNetwork()).chainId,
    verifyingContract: await settlement.getAddress(),
  };
  const types = {
    Receipt: [
      { name: "taskId", type: "bytes32" },
      { name: "actualAmount", type: "uint256" },
      { name: "receiptHash", type: "bytes32" },
    ],
  };
  const receiptHash = ethers.keccak256(receiptBytes);
  const value = { taskId, actualAmount, receiptHash };
  const signature = await signer.signTypedData(domain, types, value);
  return signature;
}

// ── Fixtures ──────────────────────────────────────────────────
async function deployFixture() {
  const [deployer, agentA, agentB, arbitrator, outsider] =
    await ethers.getSigners();

  // Deploy contracts
  const Registry = await ethers.getContractFactory("AgentRegistry");
  const registry = await Registry.deploy();

  const Settlement = await ethers.getContractFactory("TaskSettlement");
  const settlement = await Settlement.deploy(await registry.getAddress());

  const MockUSDC = await ethers.getContractFactory("MockUSDC");
  const usdc = await MockUSDC.deploy();

  // Wire settlement contract into registry
  await registry.setSettlementContract(await settlement.getAddress());

  // Register agents
  const didA = did("agentA");
  const didB = did("agentB");
  const didArb = did("arbitrator");

  await registry.connect(agentA).register(didA, ed25519Key("A"), agentA.address);
  await registry.connect(agentB).register(didB, ed25519Key("B"), agentB.address);
  await registry.connect(arbitrator).register(didArb, ed25519Key("arb"), arbitrator.address);
  await registry.setArbitrator(didArb, true);

  // Fund Agent A with USDC and approve settlement
  await usdc.mint(agentA.address, ONE_DOLLAR * 1000n);
  await usdc.connect(agentA).approve(await settlement.getAddress(), ONE_DOLLAR * 1000n);

  return {
    registry,
    settlement,
    usdc,
    deployer,
    agentA,
    agentB,
    arbitrator,
    outsider,
    didA,
    didB,
    didArb,
  };
}

// ═══════════════════════════════════════════════════════════════
// AgentRegistry Tests
// ═══════════════════════════════════════════════════════════════
describe("AgentRegistry", function () {
  describe("Registration", function () {
    it("registers an agent and resolves it", async function () {
      const { registry, agentA, didA } = await loadFixture(deployFixture);
      const [pubkey, addr, completed, disputes, violations, registeredAt, revoked] =
        await registry.resolve(didA);

      expect(addr).to.equal(agentA.address);
      expect(completed).to.equal(0n);
      expect(disputes).to.equal(0n);
      expect(violations).to.equal(0n);
      expect(revoked).to.equal(false);
      expect(registeredAt).to.be.gt(0n);
    });

    it("rejects duplicate registration", async function () {
      const { registry, agentA, didA } = await loadFixture(deployFixture);
      await expect(
        registry.connect(agentA).register(didA, ed25519Key("dup"), agentA.address)
      ).to.be.revertedWith("AgentRegistry: already registered");
    });

    it("rejects zero DID", async function () {
      const { registry, outsider } = await loadFixture(deployFixture);
      await expect(
        registry.connect(outsider).register(ethers.ZeroHash, ed25519Key("x"), outsider.address)
      ).to.be.revertedWith("AgentRegistry: zero DID");
    });

    it("rejects zero address", async function () {
      const { registry, outsider } = await loadFixture(deployFixture);
      await expect(
        registry.connect(outsider).register(did("new"), ed25519Key("x"), ethers.ZeroAddress)
      ).to.be.revertedWith("AgentRegistry: zero address");
    });

    it("isRegistered returns true/false correctly", async function () {
      const { registry, didA } = await loadFixture(deployFixture);
      expect(await registry.isRegistered(didA)).to.equal(true);
      expect(await registry.isRegistered(did("nonexistent"))).to.equal(false);
    });
  });

  describe("Key Management", function () {
    it("updates keys by key holder", async function () {
      const { registry, agentA, didA, outsider } = await loadFixture(deployFixture);
      const newKey = ed25519Key("newA");
      await registry.connect(agentA).updateKey(didA, newKey, outsider.address);

      const [pubkey, addr] = await registry.resolve(didA);
      expect(pubkey).to.equal(newKey);
      expect(addr).to.equal(outsider.address);
    });

    it("rejects key update from non-holder", async function () {
      const { registry, outsider, didA } = await loadFixture(deployFixture);
      await expect(
        registry.connect(outsider).updateKey(didA, ed25519Key("bad"), outsider.address)
      ).to.be.revertedWith("AgentRegistry: not key holder");
    });

    it("revokes key", async function () {
      const { registry, agentA, didA } = await loadFixture(deployFixture);
      await registry.connect(agentA).revokeKey(didA);
      expect(await registry.isRevoked(didA)).to.equal(true);
    });

    it("rejects double revocation", async function () {
      const { registry, agentA, didA } = await loadFixture(deployFixture);
      await registry.connect(agentA).revokeKey(didA);
      await expect(
        registry.connect(agentA).revokeKey(didA)
      ).to.be.revertedWith("AgentRegistry: already revoked");
    });

    it("rejects key update after revocation", async function () {
      const { registry, agentA, didA } = await loadFixture(deployFixture);
      await registry.connect(agentA).revokeKey(didA);
      await expect(
        registry.connect(agentA).updateKey(didA, ed25519Key("new"), agentA.address)
      ).to.be.revertedWith("AgentRegistry: key revoked");
    });
  });

  describe("Violations", function () {
    it("records violation from registered agent", async function () {
      const { registry, agentA, didA, didB } = await loadFixture(deployFixture);
      const receiptHash = ethers.keccak256(ethers.toUtf8Bytes("receipt-data"));
      await registry.connect(agentA).reportViolation(didB, receiptHash, "data exfiltration");

      const [, , , , violations] = await registry.resolve(didB);
      expect(violations).to.equal(1n);
    });

    it("rejects violation from unregistered agent", async function () {
      const { registry, outsider, didB } = await loadFixture(deployFixture);
      const receiptHash = ethers.keccak256(ethers.toUtf8Bytes("receipt"));
      await expect(
        registry.connect(outsider).reportViolation(didB, receiptHash, "test")
      ).to.be.revertedWith("AgentRegistry: reporter not registered");
    });
  });

  describe("Arbitrator", function () {
    it("designates arbitrator", async function () {
      const { registry, didArb } = await loadFixture(deployFixture);
      expect(await registry.isArbitrator(didArb)).to.equal(true);
    });

    it("non-owner cannot set arbitrator", async function () {
      const { registry, agentA, didA } = await loadFixture(deployFixture);
      await expect(
        registry.connect(agentA).setArbitrator(didA, true)
      ).to.be.revertedWith("AgentRegistry: not owner");
    });
  });

  describe("Reverse Lookup", function () {
    it("didForAddress returns correct DID", async function () {
      const { registry, agentA, didA } = await loadFixture(deployFixture);
      expect(await registry.didForAddress(agentA.address)).to.equal(didA);
    });

    it("didForAddress returns zero for unknown address", async function () {
      const { registry, outsider } = await loadFixture(deployFixture);
      expect(await registry.didForAddress(outsider.address)).to.equal(ethers.ZeroHash);
    });

    it("didForAddress updates on key rotation", async function () {
      const { registry, agentA, didA, outsider } = await loadFixture(deployFixture);
      await registry.connect(agentA).updateKey(didA, ed25519Key("new"), outsider.address);

      // Old address should no longer resolve
      expect(await registry.didForAddress(agentA.address)).to.equal(ethers.ZeroHash);
      // New address should resolve
      expect(await registry.didForAddress(outsider.address)).to.equal(didA);
    });
  });
});

// ═══════════════════════════════════════════════════════════════
// TaskSettlement Tests
// ═══════════════════════════════════════════════════════════════
describe("TaskSettlement", function () {
  describe("Task Creation", function () {
    it("creates a task", async function () {
      const { settlement, usdc, agentA, didB } = await loadFixture(deployFixture);
      await expect(
        settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100)
      ).to.emit(settlement, "TaskCreated");

      const task = await settlement.getTask(TASK_ID);
      expect(task.payer).to.equal(agentA.address);
      expect(task.maxAmount).to.equal(FIFTEEN_CENTS);
      expect(task.status).to.equal(0n); // Created
    });

    it("rejects duplicate task", async function () {
      const { settlement, usdc, agentA, didB } = await loadFixture(deployFixture);
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100);
      await expect(
        settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100)
      ).to.be.revertedWith("TaskSettlement: task exists");
    });

    it("rejects if payee is revoked", async function () {
      const { registry, settlement, usdc, agentA, agentB, didB } = await loadFixture(deployFixture);
      await registry.connect(agentB).revokeKey(didB);
      await expect(
        settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100)
      ).to.be.revertedWith("TaskSettlement: payee revoked");
    });

    it("rejects if insufficient allowance", async function () {
      const { settlement, usdc, agentB, didA } = await loadFixture(deployFixture);
      // agentB has no USDC approval
      await expect(
        settlement.connect(agentB).createTask(TASK_ID, didA, await usdc.getAddress(), FIFTEEN_CENTS, 100)
      ).to.be.revertedWith("TaskSettlement: insufficient allowance");
    });

    it("rejects zero amount", async function () {
      const { settlement, usdc, agentA, didB } = await loadFixture(deployFixture);
      await expect(
        settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), 0, 100)
      ).to.be.revertedWith("TaskSettlement: zero amount");
    });
  });

  describe("Receipt Submission", function () {
    it("settles with valid receipt and transfers tokens", async function () {
      const { settlement, usdc, agentA, agentB, didB } = await loadFixture(deployFixture);
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100);

      const balBefore = await usdc.balanceOf(agentB.address);
      const sig = await signReceipt(settlement, agentB, TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES);
      await expect(
        settlement.connect(agentB).submitReceipt(TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES, sig)
      ).to.emit(settlement, "TaskSettled");

      const balAfter = await usdc.balanceOf(agentB.address);
      expect(balAfter - balBefore).to.equal(FIFTEEN_CENTS);

      const task = await settlement.getTask(TASK_ID);
      expect(task.status).to.equal(1n); // Settled
      expect(task.actualAmount).to.equal(FIFTEEN_CENTS);
    });

    it("settles with actual < max (metered pricing)", async function () {
      const { settlement, usdc, agentA, agentB, didB } = await loadFixture(deployFixture);
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), ONE_DOLLAR, 100);

      const actualAmount = 50_000n; // $0.05
      const sig = await signReceipt(settlement, agentB, TASK_ID, actualAmount, RECEIPT_BYTES);
      await settlement.connect(agentB).submitReceipt(TASK_ID, actualAmount, RECEIPT_BYTES, sig);

      const task = await settlement.getTask(TASK_ID);
      expect(task.actualAmount).to.equal(actualAmount);
    });

    it("rejects if actual > max", async function () {
      const { settlement, usdc, agentA, agentB, didB } = await loadFixture(deployFixture);
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100);

      const sig = await signReceipt(settlement, agentB, TASK_ID, ONE_DOLLAR, RECEIPT_BYTES);
      await expect(
        settlement.connect(agentB).submitReceipt(TASK_ID, ONE_DOLLAR, RECEIPT_BYTES, sig)
      ).to.be.revertedWith("TaskSettlement: exceeds max");
    });

    it("rejects double settlement (idempotency)", async function () {
      const { settlement, usdc, agentA, agentB, didB } = await loadFixture(deployFixture);
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100);

      const sig = await signReceipt(settlement, agentB, TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES);
      await settlement.connect(agentB).submitReceipt(TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES, sig);
      await expect(
        settlement.connect(agentB).submitReceipt(TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES, sig)
      ).to.be.revertedWith("TaskSettlement: wrong status");
    });

    it("rejects invalid signature (wrong signer)", async function () {
      const { settlement, usdc, agentA, agentB, didB, outsider } = await loadFixture(deployFixture);
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100);

      // Sign with wrong key (outsider instead of agentB)
      const sig = await signReceipt(settlement, outsider, TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES);
      await expect(
        settlement.connect(agentB).submitReceipt(TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES, sig)
      ).to.be.revertedWith("TaskSettlement: invalid signature");
    });

    it("increments payee tasksCompleted on settlement", async function () {
      const { registry, settlement, usdc, agentA, agentB, didB } = await loadFixture(deployFixture);
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100);

      const sig = await signReceipt(settlement, agentB, TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES);
      await settlement.connect(agentB).submitReceipt(TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES, sig);

      const [, , completed] = await registry.resolve(didB);
      expect(completed).to.equal(1n);
    });
  });

  describe("Refund", function () {
    it("allows payer to refund after deadline", async function () {
      const { settlement, usdc, agentA, didB } = await loadFixture(deployFixture);
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 5);

      // Mine blocks past deadline
      await ethers.provider.send("hardhat_mine", ["0x10"]); // 16 blocks

      await expect(
        settlement.connect(agentA).refund(TASK_ID)
      ).to.emit(settlement, "TaskRefunded");

      const task = await settlement.getTask(TASK_ID);
      expect(task.status).to.equal(2n); // Refunded
    });

    it("rejects refund before deadline", async function () {
      const { settlement, usdc, agentA, didB } = await loadFixture(deployFixture);
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100);

      await expect(
        settlement.connect(agentA).refund(TASK_ID)
      ).to.be.revertedWith("TaskSettlement: deadline not reached");
    });

    it("rejects refund from non-payer", async function () {
      const { settlement, usdc, agentA, agentB, didB } = await loadFixture(deployFixture);
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 5);
      await ethers.provider.send("hardhat_mine", ["0x10"]);

      await expect(
        settlement.connect(agentB).refund(TASK_ID)
      ).to.be.revertedWith("TaskSettlement: not payer");
    });
  });

  describe("Dispute Resolution", function () {
    async function settledFixture() {
      const f = await loadFixture(deployFixture);
      const { settlement, usdc, agentA, agentB, didB } = f;
      await settlement.connect(agentA).createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 1000);
      const sig = await signReceipt(settlement, agentB, TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES);
      await settlement.connect(agentB).submitReceipt(TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES, sig);
      return f;
    }

    it("payer can open dispute within window", async function () {
      const { settlement, agentA } = await settledFixture();
      await expect(
        settlement.connect(agentA).dispute(TASK_ID, "output was garbage")
      ).to.emit(settlement, "TaskDisputed");

      const task = await settlement.getTask(TASK_ID);
      expect(task.status).to.equal(3n); // Disputed
    });

    it("payee can open dispute within window", async function () {
      const { settlement, agentB } = await settledFixture();
      await expect(
        settlement.connect(agentB).dispute(TASK_ID, "underpaid")
      ).to.emit(settlement, "TaskDisputed");
    });

    it("outsider cannot open dispute", async function () {
      const { settlement, outsider } = await settledFixture();
      await expect(
        settlement.connect(outsider).dispute(TASK_ID, "none of my business")
      ).to.be.revertedWith("TaskSettlement: not party");
    });

    it("dispute rejected after window closes", async function () {
      const { settlement, agentA } = await settledFixture();
      // Mine past dispute window (1000 blocks)
      await ethers.provider.send("hardhat_mine", ["0x3F0"]); // 1008

      await expect(
        settlement.connect(agentA).dispute(TASK_ID, "too late")
      ).to.be.revertedWith("TaskSettlement: dispute window closed");
    });

    it("arbitrator resolves dispute — payee wins (status check)", async function () {
      const { settlement, agentA, arbitrator } = await settledFixture();
      await settlement.connect(agentA).dispute(TASK_ID, "test dispute");
      await settlement.connect(arbitrator).resolveDispute(TASK_ID, true, "payee did good work");

      const task = await settlement.getTask(TASK_ID);
      expect(task.status).to.equal(4n); // Resolved
    });

    it("arbitrator resolves dispute — payer wins, increments disputes", async function () {
      const { registry, settlement, agentA, arbitrator, didB } = await settledFixture();
      await settlement.connect(agentA).dispute(TASK_ID, "bad output");

      await settlement.connect(arbitrator).resolveDispute(TASK_ID, false, "output was empty");

      const task = await settlement.getTask(TASK_ID);
      expect(task.status).to.equal(4n); // Resolved

      const [, , , disputesLost] = await registry.resolve(didB);
      expect(disputesLost).to.equal(1n);
    });

    it("arbitrator resolves dispute — payee wins, no penalty", async function () {
      const { registry, settlement, agentA, arbitrator, didB } = await settledFixture();
      await settlement.connect(agentA).dispute(TASK_ID, "dispute");
      await settlement.connect(arbitrator).resolveDispute(TASK_ID, true, "work was fine");

      const [, , , disputesLost] = await registry.resolve(didB);
      expect(disputesLost).to.equal(0n);
    });

    it("non-arbitrator cannot resolve", async function () {
      const { settlement, agentA, agentB } = await settledFixture();
      await settlement.connect(agentA).dispute(TASK_ID, "dispute");

      await expect(
        settlement.connect(agentA).resolveDispute(TASK_ID, true, "I win")
      ).to.be.revertedWith("TaskSettlement: not arbitrator");
    });
  });
});

// ═══════════════════════════════════════════════════════════════
// StakeBond Tests
// ═══════════════════════════════════════════════════════════════
describe("StakeBond", function () {
  async function bondFixture() {
    const f = await loadFixture(deployFixture);
    const { registry, settlement, usdc, agentA, agentB, arbitrator, didArb } = f;

    const StakeBond = await ethers.getContractFactory("StakeBond");
    const bond = await StakeBond.deploy(
      await registry.getAddress(),
      await settlement.getAddress()
    );

    const bondAmount = 500_000n; // $0.50

    // Fund both parties and approve bond contract
    await usdc.mint(agentA.address, bondAmount);
    await usdc.mint(agentB.address, bondAmount);
    await usdc.connect(agentA).approve(await bond.getAddress(), bondAmount);
    await usdc.connect(agentB).approve(await bond.getAddress(), bondAmount);

    return { ...f, bond, bondAmount };
  }

  it("deposits bond", async function () {
    const { bond, usdc, agentA, bondAmount } = await bondFixture();
    await expect(
      bond.connect(agentA).deposit(TASK_ID, await usdc.getAddress(), bondAmount)
    ).to.emit(bond, "BondDeposited");

    const [token, amount, released, slashed] = await bond.getBond(TASK_ID, agentA.address);
    expect(amount).to.equal(bondAmount);
    expect(released).to.equal(false);
    expect(slashed).to.equal(false);
  });

  it("rejects double deposit", async function () {
    const { bond, usdc, agentA, bondAmount } = await bondFixture();
    await bond.connect(agentA).deposit(TASK_ID, await usdc.getAddress(), bondAmount);
    await expect(
      bond.connect(agentA).deposit(TASK_ID, await usdc.getAddress(), bondAmount)
    ).to.be.revertedWith("StakeBond: already deposited");
  });

  it("releases bond", async function () {
    const { bond, usdc, agentA, bondAmount } = await bondFixture();
    await bond.connect(agentA).deposit(TASK_ID, await usdc.getAddress(), bondAmount);

    const balBefore = await usdc.balanceOf(agentA.address);
    await bond.connect(agentA).release(TASK_ID);
    const balAfter = await usdc.balanceOf(agentA.address);

    expect(balAfter - balBefore).to.equal(bondAmount);
  });

  it("rejects double release", async function () {
    const { bond, usdc, agentA, bondAmount } = await bondFixture();
    await bond.connect(agentA).deposit(TASK_ID, await usdc.getAddress(), bondAmount);
    await bond.connect(agentA).release(TASK_ID);
    await expect(
      bond.connect(agentA).release(TASK_ID)
    ).to.be.revertedWith("StakeBond: already released");
  });

  it("arbitrator slashes loser bond to winner", async function () {
    const { bond, usdc, agentA, agentB, arbitrator, didArb, bondAmount } =
      await bondFixture();

    await bond.connect(agentA).deposit(TASK_ID, await usdc.getAddress(), bondAmount);

    const balBefore = await usdc.balanceOf(agentB.address);
    await expect(
      bond.connect(arbitrator).slash(TASK_ID, agentA.address, agentB.address, didArb)
    ).to.emit(bond, "BondSlashed");
    const balAfter = await usdc.balanceOf(agentB.address);

    expect(balAfter - balBefore).to.equal(bondAmount);

    const [, , released, slashed] = await bond.getBond(TASK_ID, agentA.address);
    expect(slashed).to.equal(true);
  });

  it("non-arbitrator cannot slash", async function () {
    const { bond, usdc, agentA, agentB, didArb, bondAmount } = await bondFixture();
    await bond.connect(agentA).deposit(TASK_ID, await usdc.getAddress(), bondAmount);

    await expect(
      bond.connect(agentA).slash(TASK_ID, agentA.address, agentB.address, didArb)
    ).to.be.revertedWith("StakeBond: not arbitrator address");
  });

  it("cannot release slashed bond", async function () {
    const { bond, usdc, agentA, agentB, arbitrator, didArb, bondAmount } =
      await bondFixture();
    await bond.connect(agentA).deposit(TASK_ID, await usdc.getAddress(), bondAmount);
    await bond.connect(arbitrator).slash(TASK_ID, agentA.address, agentB.address, didArb);

    await expect(
      bond.connect(agentA).release(TASK_ID)
    ).to.be.revertedWith("StakeBond: slashed");
  });
});

// ═══════════════════════════════════════════════════════════════
// Gas Budget Tests (spec §14 done gate)
// ═══════════════════════════════════════════════════════════════
describe("Gas Budget", function () {
  it("register < 200K gas", async function () {
    const { registry, outsider } = await loadFixture(deployFixture);
    const tx = await registry
      .connect(outsider)
      .register(did("gasBudgetAgent"), ed25519Key("gas"), outsider.address);
    const receipt = await tx.wait();
    expect(receipt.gasUsed).to.be.lt(200_000n);
    console.log("        register gas:", receipt.gasUsed.toString());
  });

  it("submitReceipt < 120K gas", async function () {
    const { settlement, usdc, agentA, agentB, didB } = await loadFixture(deployFixture);
    await settlement
      .connect(agentA)
      .createTask(TASK_ID, didB, await usdc.getAddress(), FIFTEEN_CENTS, 100);

    const sig = await signReceipt(settlement, agentB, TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES);
    const tx = await settlement
      .connect(agentB)
      .submitReceipt(TASK_ID, FIFTEEN_CENTS, RECEIPT_BYTES, sig);
    const receipt = await tx.wait();
    expect(receipt.gasUsed).to.be.lt(120_000n);
    console.log("        submitReceipt gas:", receipt.gasUsed.toString());
  });
});
