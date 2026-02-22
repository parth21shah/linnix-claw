# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2025-02-21

### Added

- **OpenClaw TypeScript Skill** (`skills/openclaw-ts/`)
  - `linnix_authorize` — request an eBPF-enforced spend mandate
  - `linnix_status` — query mandate state, health, and receipts
  - `linnix_revoke` — revoke an active mandate
  - UDS HTTP/1.1 transport with chunked-encoding support
  - A2A skill manifest (`openclaw-skill.json`)
  - CLI entrypoint (`npx openclaw-skill`)
  - 12 unit tests (mock-based, zero external deps)

- **Settlement Contracts** (`contracts/`)
  - `AgentRegistry.sol` — DID-based agent registration, key rotation, reputation
  - `TaskSettlement.sol` — escrow, receipt verification (EIP-712), metered pricing, disputes
  - `StakeBond.sol` — collateral staking, slashing, arbitrator-controlled release
  - `MockUSDC.sol` — test ERC-20 token
  - 81 Solidity tests across 8 user scenarios

- **Documentation** (`docs/`)
  - Full technical specification (§1–§13) in `specs.md`
  - Architecture overview in `architecture.md`

- **CI Pipeline** (`.github/workflows/ci.yml`)
  - TypeScript skill: lint → build → test
  - Hardhat contracts: compile → test
  - Cross-repo cognitod Claw module tests
  - BDD spend-control scenario tests

### Notes

- Requires cognitod from [linnix-opensource](https://github.com/pshahlinux/linnix-opensource)
  branch `claw-kernel-foundation` for kernel-side enforcement
- Contracts target Solidity 0.8.24 with `viaIR: true` and optimizer at 10,000 runs
- Skill requires Node.js ≥ 22
