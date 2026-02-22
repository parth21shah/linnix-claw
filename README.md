# Linnix-Claw

**Kernel-attested AI agent commerce** — the security layer that makes AI agents
accountable for every dollar they spend.

Linnix-Claw extends [cognitod](https://github.com/pshahlinux/linnix-opensource)
with eBPF-enforced spend mandates, dual-signed execution receipts, and on-chain
settlement contracts so AI agents can transact with cryptographic proof that
the kernel approved every operation.

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│  Agent A (TypeScript)                                   │
│  ┌─────────────────────────────────────┐                │
│  │  OpenClaw Skill (@linnix/openclaw)  │                │
│  │  linnix_authorize · linnix_status   │                │
│  │  linnix_revoke                      │                │
│  └──────────────┬──────────────────────┘                │
│                 │ UDS (Unix Domain Socket)               │
├─────────────────┼───────────────────────────────────────┤
│  cognitod       ▼                                       │
│  ┌──────────────────┐  ┌──────────────┐  ┌───────────┐ │
│  │  Mandate Manager  │  │ Receipt Signer│  │ Commerce  │ │
│  │  (BPF map ops)   │  │ (Ed25519 +    │  │ Policy    │ │
│  │                   │  │  secp256k1)   │  │ (§11.1)   │ │
│  └────────┬──────────┘  └──────────────┘  └───────────┘ │
│           │ eBPF                                         │
├───────────┼─────────────────────────────────────────────┤
│  Kernel   │                                              │
│  ┌────────▼─────────┐                                    │
│  │  BPF LSM hooks   │  bprm_check_security               │
│  │  MandateMap (BPF) │  SipHash-2-4 verification         │
│  └──────────────────┘                                    │
├──────────────────────────────────────────────────────────┤
│  Settlement (On-Chain)                                   │
│  TaskSettlement.sol · AgentRegistry.sol · StakeBond.sol  │
│  Base L2 (chain ID 8453)                                 │
└──────────────────────────────────────────────────────────┘
```

## Repository Structure

```
linnix-claw/
├── contracts/           # Solidity settlement contracts
│   ├── AgentRegistry.sol
│   ├── TaskSettlement.sol
│   ├── StakeBond.sol
│   ├── interfaces/
│   └── test/MockUSDC.sol
├── docs/
│   ├── specs.md         # Full technical specification (§1–§13)
│   └── architecture.md  # Architecture overview
├── scripts/
│   └── contracts/       # Deploy & test scripts
├── skills/
│   └── openclaw-ts/     # TypeScript A2A skill plugin
│       ├── src/
│       │   ├── tools.ts       # linnix_authorize, linnix_status, linnix_revoke
│       │   ├── transport.ts   # UDS HTTP/1.1 client
│       │   ├── types.ts       # API types matching cognitod Rust structs
│       │   ├── cli.ts         # CLI entrypoint
│       │   └── index.ts       # Barrel export
│       ├── tests/
│       ├── openclaw-skill.json  # A2A skill manifest
│       ├── package.json
│       └── tsconfig.json
├── test/                # Hardhat Solidity tests
│   ├── Settlement.test.js
│   └── UserScenarios.test.js
├── hardhat.config.js
├── package.json         # Root workspace
└── .github/workflows/ci.yml
```

## Quick Start

### Prerequisites

- Node.js ≥ 22
- A running [cognitod](https://github.com/pshahlinux/linnix-opensource) instance
  with `--mandate` enabled and UDS configured

### Install & Build

```bash
npm install
npm run build
```

### Run Tests

```bash
# All tests (skill + contracts)
npm test

# Skill tests only
npm run test:skill

# Contract tests only
npm run test:contracts
```

### Use the OpenClaw Skill CLI

```bash
# Check cognitod connectivity
npx openclaw-skill ping --socket /var/run/linnix/cognitod.sock

# Authorize a command
npx openclaw-skill authorize \
  --pid 1234 \
  --args "/usr/bin/curl,-s,https://api.example.com" \
  --ttl 30000

# Check status
npx openclaw-skill status --mandate-id <id>

# Revoke
npx openclaw-skill revoke --mandate-id <id>

# Print A2A skill descriptor
npx openclaw-skill descriptor
```

## How It Works

1. **Agent requests authorization** via `linnix_authorize` tool → UDS → cognitod
2. **cognitod creates a mandate** in the BPF map with SipHash-verified args
3. **Kernel LSM hook** checks every `execve()` against the mandate map
4. **On completion**, cognitod produces a dual-signed receipt (Ed25519 + secp256k1)
5. **Receipt settles on-chain** via `TaskSettlement.sol` with USDC payment
6. **Disputes** are resolved by verifying kernel attestation on-chain

## Specification

Full technical specification covering all 13 sections is in
[docs/specs.md](docs/specs.md). Key sections:

| Section | Topic |
|---------|-------|
| §1 | Data Structures (MandateKey, MandateValue) |
| §2 | BPF LSM Programs (bprm_check_security hook) |
| §3 | Mandate API (POST/GET/DELETE /mandates) |
| §4 | A2A Agent Card Extension |
| §5 | Execution Receipt Format (dual-signed) |
| §6 | Settlement Contracts (TaskSettlement, AgentRegistry, StakeBond) |
| §7 | Dispute Resolution Protocol |
| §8 | Fiat Currency Support |
| §9 | Spend Controls |
| §10 | Security Considerations |
| §11 | Kernel Compatibility Matrix |

## Relationship to cognitod

The Claw Rust modules (mandate, receipt, identity, commerce, spend, compliance,
privacy, claw_metrics) live in the
[cognitod crate](https://github.com/pshahlinux/linnix-opensource/tree/claw-kernel-foundation/cognitod)
since they're deeply integrated with the eBPF runtime. This repo contains:

- **Skills** — Client-side TypeScript tools that agents use to interact with cognitod
- **Contracts** — On-chain settlement layer (Solidity)
- **Docs** — Specifications and architecture documentation

## License

- **Skills & Docs**: AGPL-3.0-or-later OR LicenseRef-Linnix-Commercial
- **Contracts**: MIT (for maximum on-chain composability)
- **eBPF programs** (in cognitod repo): GPL-2.0-only OR MIT
