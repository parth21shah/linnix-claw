# Linnix-Claw: Architecture

**Kernel-attested agent execution runtime for autonomous AI commerce.**

Linnix-Claw extends the Linnix observability platform with three capabilities no other agent framework provides: (1) BPF LSM kernel enforcement that blocks unauthorized syscalls before they execute, (2) cryptographically signed execution receipts from the kernel's sequencer ring, and (3) contract-native settlement that releases payment only upon verified task completion. No single company owns the payment rails, the identity registry, or the execution proofs.

---

## System Topology

```
┌──────────────────────────────────────────────────────────────────────────┐
│                          AGENT HOST                                     │
│                                                                         │
│  ┌─────────────────────┐        ┌──────────────────────────────────┐    │
│  │   OpenClaw Gateway   │  UDS   │         Cognitod                 │    │
│  │   (Node.js / TS)     │◄──────►│         (Rust Daemon)           │    │
│  │                       │        │                                  │    │
│  │  ┌─────────────────┐ │        │  ┌────────────┐ ┌────────────┐  │    │
│  │  │ Linnix-Claw Skill│ │        │  │  Mandate   │ │ Enforcement│  │    │
│  │  │  - authorize     │─┤POST   │  │  Manager   │ │   Queue    │  │    │
│  │  │  - revoke        │ │/mandate│  │            │ │            │  │    │
│  │  │  - status        │ │        │  └─────┬──────┘ └────────────┘  │    │
│  │  └─────────────────┘ │        │        │ write                   │    │
│  │                       │  SSE   │        ▼                         │    │
│  │  ┌─────────────────┐ │◄──────┤  ┌────────────┐                  │    │
│  │  │ Receipt Consumer │ │/stream│  │  BPF Map   │                  │    │
│  │  │  - mandate_ok    │ │        │  │ (LRU Hash) │                  │    │
│  │  │  - mandate_deny  │ │        │  └─────┬──────┘                  │    │
│  │  └────────┬─────────┘ │        │        │                         │    │
│  │           │            │        │        │ mmap                    │    │
│  └───────────┼────────────┘        └────────┼────────────────────────┘    │
│              │                              │                             │
│──────────────┼──────────────────────────────┼─────────────────── kernel ──│
│              │                              │                             │
│              │                    ┌─────────▼──────────────────┐          │
│              │                    │     BPF LSM Programs        │          │
│              │                    │                              │          │
│              │                    │  bprm_check_security         │          │
│              │                    │   → hash argv with SipHash  │          │
│              │                    │   → lookup MANDATE_MAP       │          │
│              │                    │   → allow (0) or deny (EPERM)│         │
│              │                    │   → push receipt to ring     │          │
│              │                    │                              │          │
│              │                    │  socket_connect              │          │
│              │                    │   → hash addr:port           │          │
│              │                    │   → lookup MANDATE_MAP       │          │
│              │                    │   → allow or deny            │          │
│              │                    │                              │          │
│              │                    │  SEQUENCER_RING ◄── receipts │          │
│              │                    └──────────────────────────────┘          │
│                                                                            │
└────────────────────────────────────────────────────────────────────────────┘
              │
              │  Execution receipts (Ed25519-signed)
              ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                      EVM L2 (Base / Arbitrum / Optimism)                │
│                                                                         │
│  ┌──────────────────────┐       ┌───────────────────────┐              │
│  │   AgentRegistry.sol   │       │   TaskSettlement.sol   │              │
│  │                        │       │                        │              │
│  │  register(did, pubkey) │       │  approve(token, amt)   │              │
│  │  reputation(did) → u64 │       │  submitReceipt(sig)    │              │
│  │  resolve(did) → pubkey │       │  refund(taskId)        │              │
│  │                        │       │  dispute(taskId)       │              │
│  │  Permissionless.       │       │                        │              │
│  │  No admin keys.        │       │  Non-custodial.        │              │
│  │  Immutable.            │       │  Funds never held.     │              │
│  └──────────────────────┘       └───────────────────────┘              │
│                                                                         │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Domains

The architecture separates into four isolation domains. Each can fail independently without compromising the others.

### Domain 1: OpenClaw Gateway (User Space — Node.js)

**Role:** LLM reasoning engine and external A2A network interface.

OpenClaw is an existing open-source AI assistant platform (MIT-licensed, 201k GitHub stars). Linnix-Claw ships as an **OpenClaw skill** — a TypeScript plugin that registers with OpenClaw's skill platform and intercepts tool execution.

**What the skill does:**
- Registers three tools: `linnix_authorize`, `linnix_revoke`, `linnix_status`.
- Before every `tools.exec` invocation, calls cognitod's mandate API over Unix domain socket (`/var/run/linnix/cognitod.sock`).
- If cognitod denies the mandate (enforcement active, policy check failed), the skill returns an A2A `FAILED` task status to the counterparty. The command never executes.
- After successful execution, consumes the kernel execution receipt from cognitod's SSE `/stream` endpoint.
- Passes the signed receipt to the settlement layer (on-chain contract or off-chain billing webhook).

**What the skill does NOT do:**
- No `neon` FFI. No V8 coupling. No shared memory. The skill communicates with cognitod over a Unix domain socket (~5μs latency). This is fast enough — mandate submission happens once per tool invocation (tens per task, not millions).
- No wallet management. The skill delegates signing and transaction submission to a separate settlement module.

**A2A compliance:** Generates `/.well-known/agent-card.json` per the A2A v0.3.0 spec (Linux Foundation). Includes W3C DID, Ed25519 public key, supported settlement chains, pricing model, and kernel attestation capability flag.

### Domain 2: Cognitod Daemon (User Space — Rust)

**Role:** Mandate lifecycle manager, BPF map controller, receipt signer.

This is the existing Linnix daemon, extended with a mandate subsystem. Cognitod already manages eBPF programs, maintains process state, runs the enforcement queue, and exposes an HTTP/SSE API. The mandate system builds on all of these.

**New components added to cognitod:**

| Component | Location | Purpose |
|-----------|----------|---------|
| `MandateManager` | `cognitod/src/mandate.rs` | Hashes command args with SipHash-2-4, writes `MandateKey → MandateValue` into BPF LRU map, tracks active mandates, handles expiry/revocation |
| `MandateReceipt` | `cognitod/src/mandate.rs` | Signs execution receipts with the agent's Ed25519 key. Receipt includes `kernel_seq` from the sequencer ring. |
| Mandate API routes | `cognitod/src/api/mod.rs` | `POST /mandates`, `DELETE /mandates/{id}`, `GET /mandates`. Extends existing Axum router. |
| LSM loader | `cognitod/src/bpf_config.rs` | Detects `CONFIG_BPF_LSM` at runtime, loads LSM programs, falls back to observability-only mode. |
| Spend tracker | `cognitod/src/mandate.rs` | Per-counterparty cumulative spend tracking. Enforces daily/monthly/per-tx limits from config. |

**Integration with existing systems:**
- The `EnforcementQueue` gains a new `ActionType::AuthorizeExec { pid, cmd_hash, expires_at }` alongside the existing `KillProcess`. The propose → approve → execute lifecycle applies to mandates requiring human approval.
- The sequencer ring (1M-slot mmap'd array, atomic ticket counter) is shared between the existing process lifecycle probes and the new LSM receipt producer. Receipts get globally ordered sequence numbers alongside fork/exec/exit events.
- The circuit breaker can auto-revoke mandates for a PID if it detects the process is consuming excessive resources.

### Domain 3: BPF LSM Programs (Kernel Space — eBPF)

**Role:** Default-deny execution guard. Blocks unauthorized syscalls at the kernel level, before the binary runs. Produces cryptographic execution receipts.

**Why BPF LSM, not `bpf_override_return`:**
- `bpf_override_return` only works on kprobes attached to functions marked `ALLOW_ERROR_INJECTION`. `execve` is not error-injectable in mainline kernels.
- BPF tracepoint programs cannot modify return values.
- BPF LSM (`BPF_PROG_TYPE_LSM`) is the correct, supported mechanism for eBPF access control. It hooks Linux Security Module callbacks. Available since kernel 5.7.

**LSM hooks:**

| Hook | Syscall | Interception Point |
|------|---------|-------------------|
| `bprm_check_security` | `execve`, `execveat` | After binary is resolved, before it runs. Has access to `linux_binprm->filename` and argv. |
| `socket_connect` | `connect` | Before outbound TCP/UDP connection is established. Has access to `sockaddr` (IP + port). |

**Execution logic (per hook):**

```
1. Extract arguments from kernel struct (filename, argv, or sockaddr)
2. Compute SipHash-2-4 of arguments using per-boot random key
3. Construct MandateKey { pid: current->tgid, cmd_hash: hash }
4. Lookup MandateKey in MANDATE_MAP (BPF LRU hash map)
5. If found AND not expired:
   → Return 0 (allow)
   → Push execution receipt to SEQUENCER_RING with kernel_seq ticket
6. If not found OR expired:
   → Check MANDATE_MODE flag:
     - MODE_ENFORCE → return -EPERM (block the syscall)
     - MODE_MONITOR → return 0 (allow) but tag receipt as "unmanaged"
7. In all cases, increment metrics counters
```

**BPF maps (new, mandate-specific):**

| Map | Type | Max Entries | Key | Value |
|-----|------|-------------|-----|-------|
| `MANDATE_MAP` | `BPF_MAP_TYPE_LRU_HASH` | 65,536 | `MandateKey` (12 bytes) | `MandateValue` (16 bytes) |
| `MANDATE_MODE` | `Array<u32>` | 1 | index 0 | 0=monitor, 1=enforce |
| `SIPHASH_KEY` | `Array<u128>` | 1 | index 0 | 128-bit SipHash key (`.rodata`, read-only after load) |

**SipHash-2-4 rationale:** FNV-1a (from the original spec) is non-cryptographic; collisions are trivially constructable. SipHash-2-4 is ~3ns per hash, resists adversarial collisions, and is already used internally by the Linux kernel for hash table randomization. The 128-bit key is seeded from `/dev/urandom` at eBPF load time and stored in the BPF `.rodata` section (`BPF_F_RDONLY_PROG`) so it cannot be modified at runtime.

**Degradation:** If the kernel lacks `CONFIG_BPF_LSM=y` (checked by reading `/sys/kernel/security/lsm` for the "bpf" entry), cognitod runs in observability-only mode. Mandates are accepted via the API and tracked, but the kernel does not enforce them. This mirrors the existing BTF degradation pattern.

### Domain 4: Settlement Layer (EVM L2 — Solidity)

**Role:** Trustless, vendor-free task settlement. No single company owns the payment rails.

**Design principle: non-custodial.** The settlement contract never holds funds in escrow. Instead, it orchestrates conditional ERC-20 transfers using the `approve` + `transferFrom` pattern. Agent A approves the contract to spend up to `maxAmount` of a stablecoin. The contract only calls `transferFrom` when a valid, signed execution receipt is submitted. Funds never "sit in" the contract, avoiding money transmission classification.

**Why not x402:** x402 is a Coinbase protocol. Relying on a single company's SDK and facilitator service for settlement contradicts the thesis that no one entity should control agent commerce rails. The smart contract IS the protocol — auditable, forkable, deployed identically on every chain.

**Contracts:**

#### `AgentRegistry.sol`

Permissionless identity registry. No admin keys, no governance, no owner.

| Function | Signature | Description |
|----------|-----------|-------------|
| `register` | `register(bytes32 did, bytes32 pubkey)` | Agent self-registers W3C DID + Ed25519 public key. Emits `AgentRegistered`. |
| `resolve` | `resolve(bytes32 did) → (bytes32 pubkey, uint256 tasksCompleted, uint256 disputesLost, uint256 registeredAt)` | Lookup agent identity and reputation score. |
| `incrementCompleted` | `incrementCompleted(bytes32 did)` | Called by `TaskSettlement` on successful settlement. |
| `incrementDisputes` | `incrementDisputes(bytes32 did)` | Called by `TaskSettlement` on dispute ruling. |

#### `TaskSettlement.sol`

Non-custodial conditional payment. Supports any ERC-20 token on any EVM chain.

| Function | Signature | Description |
|----------|-----------|-------------|
| `createTask` | `createTask(bytes32 taskId, bytes32 payeeDid, address token, uint256 maxAmount, uint256 deadline)` | Agent A approves token spend and registers task. No funds transferred yet. Emits `TaskCreated`. |
| `submitReceipt` | `submitReceipt(bytes32 taskId, Receipt calldata receipt, bytes calldata signature)` | Agent B submits kernel execution receipt. Contract verifies Ed25519 signature against `AgentRegistry`. Transfers `actualAmount ≤ maxAmount` from Agent A to Agent B. Emits `TaskSettled`. |
| `refund` | `refund(bytes32 taskId)` | Agent A revokes approval if no receipt arrives before `deadline`. Emits `TaskRefunded`. |
| `dispute` | `dispute(bytes32 taskId, string calldata reason)` | Either party opens a dispute within `disputeWindow` blocks after receipt submission. Pauses settlement. Emits `TaskDisputed`. |
| `resolveDispute` | `resolveDispute(bytes32 taskId, bool payeeWins)` | Designated arbitrator agent resolves. Transfers funds to winner. Updates reputation in `AgentRegistry`. |

**Idempotency:** `mapping(bytes32 => bool) public settled` prevents double-settlement. `submitReceipt` reverts if `taskId` was already settled.

**Chain-agnostic deployment:** Both contracts deploy to Base, Arbitrum, and Optimism at identical addresses using `CREATE2` deterministic deployer. The OpenClaw skill auto-discovers which chains the counterparty supports from their `agent-card.json`.

---

## Execution Pipeline

Step-by-step flow for a single agent-to-agent task:

```
Agent A                          Agent B
   │                                │
   │  1. GET /.well-known/          │
   │     agent-card.json            │
   │ ──────────────────────────────►│
   │                                │
   │  2. A2A SendMessage            │
   │     {task: "fetch dataset",    │
   │      maxSpend: 15 cents}       │
   │ ──────────────────────────────►│
   │                                │
   │  3. Agent A approves token     │
   │     spend on TaskSettlement    │
   │ ──► EVM: approve(contract, 15) │
   │                                │
   │  4. Agent A calls createTask   │
   │ ──► EVM: createTask(...)       │
   │                                │
   │                                │  5. OpenClaw LLM decides:
   │                                │     run `curl https://api.supplier.com/data`
   │                                │
   │                                │  6. Linnix skill calls cognitod:
   │                                │     POST /mandates
   │                                │     {pid, args: ["curl","..."], expiry: 5000ms}
   │                                │
   │                                │  7. Cognitod hashes args (SipHash-2-4)
   │                                │     writes MandateKey to BPF LRU map
   │                                │
   │                                │  8. OpenClaw spawns child process: curl ...
   │                                │
   │                                │  9. KERNEL: sys_execve fires
   │                                │     → LSM bprm_check_security runs
   │                                │     → SipHash of live argv
   │                                │     → MANDATE_MAP lookup → FOUND
   │                                │     → return 0 (allow)
   │                                │     → push receipt to SEQUENCER_RING
   │                                │
   │                                │  10. curl executes, returns data
   │                                │
   │                                │  11. Cognitod reads receipt from ring
   │                                │      Signs with Ed25519 key
   │                                │      Streams via SSE /stream
   │                                │
   │                                │  12. Linnix skill receives signed receipt
   │                                │      Calls TaskSettlement.submitReceipt(...)
   │                                │
   │                                │  13. EVM: contract verifies signature
   │                                │      against AgentRegistry pubkey
   │                                │      transferFrom(AgentA, AgentB, 15 cents)
   │                                │
   │  14. A2A Task → COMPLETED      │
   │ ◄──────────────────────────────│
   │      (includes data + receipt) │
```

**Negative path (unauthorized command):**

```
   │                                │  5. LLM tricked by prompt injection:
   │                                │     run `rm -rf /tmp/important`
   │                                │
   │                                │  6. Skill calls POST /mandates
   │                                │     Cognitod: policy check fails
   │                                │     (cmd not in allowlist for this task)
   │                                │     → returns 403
   │                                │
   │                                │  7. OR: mandate accepted but different
   │                                │     args executed at runtime:
   │                                │     KERNEL: SipHash mismatch
   │                                │     → MANDATE_MAP lookup → NOT FOUND
   │                                │     → return -EPERM
   │                                │     → process killed before binary loads
   │                                │
   │  8. A2A Task → FAILED          │
   │ ◄──────────────────────────────│
   │     {reason: "mandate_denied"} │
```

---

## Security Layers

Linnix-Claw operates alongside OpenClaw's existing security stack. Each layer catches a different class of threat:

| Layer | Mechanism | What It Catches | What It Misses |
|-------|-----------|-----------------|----------------|
| **Pre-deploy** | VirusTotal + Code Insight (OpenClaw) | Known malware, trojans, suspicious code patterns in skills | Novel threats, prompt injection, runtime behavior changes |
| **Runtime isolation** | Docker sandbox (OpenClaw) | Container escapes, filesystem access, network egress | Authorized tools doing unauthorized things |
| **Kernel enforcement** | BPF LSM (Linnix-Claw) | Unauthorized execve/connect at syscall level, prompt-injected commands, expired mandates | Application-level data manipulation (curl runs but returns forged data) |
| **Execution proof** | Sequencer receipts (Linnix-Claw) | Fabricated "I did the work" claims. Provides monotonic, un-forgeable ordering. | Does not prove output quality or correctness |
| **Financial** | Non-custodial settlement (Linnix-Claw) | Payment fraud, double-spend, non-delivery | Does not assess whether the delivered data has business value |

**Honest limitation:** The kernel receipt proves execution, not outcome. It attests "this exact binary ran with these args at this nanosecond and exited with code 0." It does NOT prove the output was correct, useful, or delivered to the counterparty. For high-value tasks, agents should add application-level verification (output checksums, LLM quality scoring) on top.

---

## Deployment Modes

| Mode | Kernel Requirement | Behavior | Use Case |
|------|-------------------|----------|----------|
| **Full enforcement** | `CONFIG_BPF_LSM=y`, kernel ≥ 5.7, BTF | Block unauthorized syscalls, sign receipts, settle on-chain | Production agent commerce |
| **Monitor only** | `CONFIG_BPF_LSM=y`, kernel ≥ 5.7, BTF | Log violations but don't block. Receipts still signed. | Validating mandate policies before enforcing |
| **Observability only** | Kernel ≥ 5.8, BTF (existing Linnix) | No mandate enforcement. Standard process lifecycle monitoring. Mandate API accepts requests and tracks them, but kernel doesn't verify. | Kernels without BPF LSM support |
| **Off-chain settlement** | Any mode above | Signed receipts sent to billing webhook instead of EVM contract | Enterprise agents with existing vendor billing |

---

## Repository Structure

```
linnix-claw/                          # New repo: linnix-os/linnix-claw
├── openclaw-skill/                   # TypeScript — OpenClaw skill plugin
│   ├── package.json
│   ├── tsconfig.json
│   └── src/
│       ├── index.ts                  # Skill registration with OpenClaw
│       ├── mandate.ts                # Submit/revoke/query mandates via cognitod UDS
│       ├── receipt.ts                # SSE consumer for execution receipts
│       ├── a2a.ts                    # Agent card generation, A2A JSON-RPC helpers
│       ├── settlement/
│       │   ├── on-chain.ts           # EVM contract interaction (ethers.js/viem)
│       │   └── off-chain.ts          # Billing webhook adapter (Stripe, invoice, etc.)
│       └── config.ts                 # Pricing, spend limits, chain preferences
│
├── contracts/                        # Solidity — EVM settlement + identity
│   ├── src/
│   │   ├── AgentRegistry.sol         # Permissionless DID + pubkey registry
│   │   ├── TaskSettlement.sol        # Non-custodial conditional payment
│   │   └── interfaces/
│   │       ├── IAgentRegistry.sol
│   │       └── ITaskSettlement.sol
│   ├── test/
│   │   ├── AgentRegistry.t.sol
│   │   └── TaskSettlement.t.sol
│   ├── script/
│   │   └── Deploy.s.sol              # CREATE2 deterministic multi-chain deploy
│   └── foundry.toml
│
├── docs/
│   ├── architecture.md               # This document
│   └── specs.md                      # Technical specifications
│
├── examples/
│   ├── agent-card.json               # Sample A2A agent card with settlement
│   └── receipt.json                   # Sample signed execution receipt
│
└── README.md
```

**Changes to linnix-opensource (cognitod):**

| File | Change |
|------|--------|
| `linnix-ai-ebpf/linnix-ai-ebpf-ebpf/src/program.rs` | Add `#[lsm]` programs for `bprm_check_security` and `socket_connect` |
| `linnix-ai-ebpf/linnix-ai-ebpf-common/src/lib.rs` | Add `MandateKey`, `MandateValue`, `MandateReceipt` structs. Add `EventType::MandateAllow = 8`, `EventType::MandateDeny = 9` |
| `cognitod/src/mandate.rs` | New file: `MandateManager`, SipHash-2-4 engine, Ed25519 receipt signer, spend tracker |
| `cognitod/src/enforcement.rs` | Add `ActionType::AuthorizeExec { pid, cmd_hash, expires_at }` |
| `cognitod/src/api/mod.rs` | Add `POST /mandates`, `DELETE /mandates/{id}`, `GET /mandates` routes |
| `cognitod/src/bpf_config.rs` | Add LSM capability detection, LSM program loader, fallback logic |
| `cognitod/src/config.rs` | Add `MandateConfig` section (mode, spend limits, SipHash seed path) |

---

## Integration with OpenClaw Security Stack

```
                      ClawHub Skill Publish
                             │
                             ▼
                    ┌────────────────┐
                    │   VirusTotal   │  "Is this skill's CODE malicious?"
                    │  Code Insight  │  (static, pre-deploy)
                    └───────┬────────┘
                            │ clean
                            ▼
                    Skill installed in OpenClaw
                            │
                            ▼
                    ┌────────────────┐
                    │ Docker Sandbox │  "Can this process escape?"
                    │   (OpenClaw)   │  (runtime isolation)
                    └───────┬────────┘
                            │
                            ▼
                    Agent decides to run a tool
                            │
                            ▼
                    ┌────────────────┐
                    │  Linnix-Claw   │  "Is THIS EXACT COMMAND authorized
                    │  BPF LSM      │   RIGHT NOW for THIS PID?"
                    │               │  (kernel enforcement, per-syscall)
                    └───────┬────────┘
                            │ allowed
                            ▼
                    Command executes
                            │
                            ▼
                    ┌────────────────┐
                    │ Signed Receipt │  "Prove the work happened."
                    │ (Ed25519 +     │  (kernel-attested, un-forgeable
                    │  kernel_seq)   │   without kernel compromise)
                    └───────┬────────┘
                            │
                            ▼
                    ┌────────────────┐
                    │  Settlement    │  "Release payment."
                    │  (on-chain or  │  (trustless or off-chain billing)
                    │   off-chain)   │
                    └────────────────┘
```

VirusTotal answers: *"Is this skill safe to install?"*
Docker answers: *"Is this process contained?"*
Linnix-Claw answers: *"Is this specific action authorized to execute at this moment, and can I prove it happened?"*
