// skills/openclaw-ts/src/types.ts — API types matching cognitod Rust structs
//
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Linnix-Commercial

// ── Mandate Types ───────────────────────────────────────────────────────────

/** Status of a mandate in its lifecycle. */
export type MandateStatus = "active" | "expired" | "revoked" | "executed";

/** Request body for POST /mandates. */
export interface MandateRequest {
  pid: number;
  args: string[];
  ttl_ms: number;
  container_id?: string;
  monitor_only?: boolean;
  task_id?: string;
  max_spend_cents?: number;
}

/** Key info returned in mandate responses. */
export interface MandateKeyInfo {
  pid: number;
  start_time_ns: number;
  cmd_hash: number;
}

/** Response from POST /mandates, GET /mandates/{id}. */
export interface MandateResponse {
  id: string;
  key: MandateKeyInfo;
  expires_at_ms: number;
  status: MandateStatus;
  enforced: boolean;
  enforcement_mode: string;
}

/** Stats from GET /mandates/stats. */
export interface MandateStats {
  active_count: number;
  total_created: number;
  total_expired: number;
  total_revoked: number;
  total_executed: number;
  bpf_map_usage: number;
  bpf_map_capacity: number;
  backpressure_active: boolean;
}

/** Health from GET /health/mandate. */
export interface MandateHealth {
  status: string;
  bpf_lsm_loaded: boolean;
  enforcement_mode: string;
  map_usage_percent: number;
  siphash_key_set: boolean;
  reconciliation_interval_secs: number;
}

// ── Receipt Types ───────────────────────────────────────────────────────────

export interface ExecutionDetails {
  pid: number;
  ppid?: number;
  binary: string;
  args_hash: string;
  exit_code: number;
  started_at_ns?: number;
  finished_at_ns?: number;
  duration_ms: number;
  cpu_pct?: number;
  mem_pct?: number;
}

export interface AttestationDetails {
  kernel_seq?: number;
  kernel_boot_id: string;
  sequencer_ring_size?: number;
  lsm_hook: string;
  enforcement_mode: string;
}

export interface DomainSeparator {
  name: string;
  version: string;
  chain_id: number;
  verifying_contract: string;
  salt: string;
}

export interface ExecutionReceipt {
  version: string;
  mandate_id: string;
  task_id?: string;
  agent_did: string;
  execution: ExecutionDetails;
  attestation: AttestationDetails;
  domain: DomainSeparator;
  signature: string;
  secp256k1_signature: string;
}

// ── Agent Card Types ────────────────────────────────────────────────────────

export interface AgentCard {
  name: string;
  description: string;
  version: string;
  supportedInterfaces: SupportedInterface[];
  capabilities: Capabilities;
  skills: Skill[];
  "x-linnix-claw": ClawExtension;
}

export interface SupportedInterface {
  url: string;
  protocolBinding: string;
  protocolVersion: string;
}

export interface Capabilities {
  streaming: boolean;
  pushNotifications: boolean;
  kernelAttestation: boolean;
}

export interface Skill {
  id: string;
  name: string;
  description: string;
  tags: string[];
  inputModes: string[];
  outputModes: string[];
}

export interface ClawExtension {
  version: string;
  did: string;
  publicKey: string;
  ethereumAddress: string;
  kernelAttestation: boolean;
  enforcementMode: string;
  settlement: SettlementInfo;
}

export interface SettlementInfo {
  chains: ChainInfo[];
  acceptedTokens: TokenInfo[];
  receiptAuth: string;
}

export interface ChainInfo {
  network: string;
  chainId: number;
}

export interface TokenInfo {
  symbol: string;
  address: string;
  network: string;
}

// ── Pipe Handshake Types (§2.6) ─────────────────────────────────────────────

/** Pre-exec handshake message sent over the pipe FD. */
export interface HandshakeRequest {
  type: "mandate_request";
  version: "0.1";
  pid: number;
  args: string[];
  ttl_ms: number;
  task_id?: string;
  max_spend_cents?: number;
}

/** Handshake response from cognitod. */
export interface HandshakeResponse {
  type: "mandate_granted" | "mandate_denied";
  mandate_id?: string;
  expires_at_ms?: number;
  enforcement_mode?: string;
  error?: string;
}

// ── Tool Result Types ───────────────────────────────────────────────────────

export interface AuthorizeResult {
  mandate_id: string;
  pid: number;
  expires_at_ms: number;
  status: MandateStatus;
  enforced: boolean;
  enforcement_mode: string;
}

export interface StatusResult {
  mandate?: MandateResponse;
  receipt?: ExecutionReceipt;
  health: MandateHealth;
  stats: MandateStats;
}

export interface RevokeResult {
  mandate_id: string;
  revoked: boolean;
}
