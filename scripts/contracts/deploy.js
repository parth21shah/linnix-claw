import pkg from "hardhat";
const { ethers } = pkg;

async function main() {
  const [deployer] = await ethers.getSigners();
  console.log("Deployer:", deployer.address);
  console.log("Balance:", ethers.formatEther(await ethers.provider.getBalance(deployer.address)), "ETH");

  // 1. Deploy AgentRegistry
  console.log("\n── Deploying AgentRegistry ──");
  const Registry = await ethers.getContractFactory("AgentRegistry");
  const registry = await Registry.deploy();
  await registry.waitForDeployment();
  const registryAddr = await registry.getAddress();
  console.log("AgentRegistry:", registryAddr);

  // 2. Deploy TaskSettlement (wired to registry)
  console.log("\n── Deploying TaskSettlement ──");
  const Settlement = await ethers.getContractFactory("TaskSettlement");
  const settlement = await Settlement.deploy(registryAddr);
  await settlement.waitForDeployment();
  const settlementAddr = await settlement.getAddress();
  console.log("TaskSettlement:", settlementAddr);

  // 3. Deploy StakeBond (wired to registry + settlement)
  console.log("\n── Deploying StakeBond ──");
  const Bond = await ethers.getContractFactory("StakeBond");
  const bond = await Bond.deploy(registryAddr, settlementAddr);
  await bond.waitForDeployment();
  const bondAddr = await bond.getAddress();
  console.log("StakeBond:", bondAddr);

  // 4. Wire settlement contract into registry
  console.log("\n── Wiring contracts ──");
  const tx = await registry.setSettlementContract(settlementAddr);
  await tx.wait();
  console.log("Registry.setSettlementContract →", settlementAddr);

  // Summary
  console.log("\n═══════════════════════════════════");
  console.log("  Linnix-Claw Settlement Contracts");
  console.log("═══════════════════════════════════");
  console.log("  AgentRegistry:  ", registryAddr);
  console.log("  TaskSettlement: ", settlementAddr);
  console.log("  StakeBond:      ", bondAddr);
  console.log("═══════════════════════════════════\n");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
