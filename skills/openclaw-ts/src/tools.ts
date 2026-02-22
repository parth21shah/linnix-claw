// src/tools.ts — OpenClaw skill tools: linnix_authorize, linnix_status, linnix_revoke
//
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Linnix-Commercial

import { UdsTransport } from "./transport.js";
import type {
  MandateRequest,
  MandateResponse,
  MandateStats,
  MandateHealth,
  ExecutionReceipt,
  AuthorizeResult,
  StatusResult,
  RevokeResult,
} from "./types.js";

/**
 * OpenClaw skill providing three A2A-compatible tools over the cognitod
 * Unix domain socket.
 *
 * Tools:
 *   - `linnix_authorize` — Create a mandate for an AI agent task
 *   - `linnix_status`    — Check mandate status, receipt, and system health
 *   - `linnix_revoke`    — Revoke an active mandate
 */
export class OpenClawSkill {
  private readonly transport: UdsTransport;

  constructor(transport: UdsTransport) {
    this.transport = transport;
  }

  // ── linnix_authorize ────────────────────────────────────────────────────

  /**
   * Create a kernel-attested mandate for the given process/task.
   *
   * Maps to: `POST /mandates`
   *
   * @param pid        - Process ID to authorize
   * @param args       - Command arguments
   * @param ttlMs      - Time-to-live in milliseconds
   * @param opts       - Optional: container_id, monitor_only, task_id, max_spend_cents
   * @returns Mandate authorization result
   */
  async authorize(
    pid: number,
    args: string[],
    ttlMs: number,
    opts?: {
      containerId?: string;
      monitorOnly?: boolean;
      taskId?: string;
      maxSpendCents?: number;
    },
  ): Promise<AuthorizeResult> {
    const body: MandateRequest = {
      pid,
      args,
      ttl_ms: ttlMs,
      container_id: opts?.containerId,
      monitor_only: opts?.monitorOnly ?? false,
      task_id: opts?.taskId,
      max_spend_cents: opts?.maxSpendCents,
    };

    const res = await this.transport.post<MandateResponse>("/mandates", body);

    if (res.status !== 201) {
      const errBody = res.body as unknown as { error?: string };
      throw new OpenClawError(
        `authorize failed (${res.status}): ${errBody?.error ?? "unknown"}`,
        res.status,
      );
    }

    return {
      mandate_id: res.body.id,
      pid: res.body.key.pid,
      expires_at_ms: res.body.expires_at_ms,
      status: res.body.status,
      enforced: res.body.enforced,
      enforcement_mode: res.body.enforcement_mode,
    };
  }

  // ── linnix_status ───────────────────────────────────────────────────────

  /**
   * Get comprehensive status: mandate details, receipt (if executed),
   * system health, and aggregate stats.
   *
   * Maps to:
   *   - `GET /mandates/{id}` (optional)
   *   - `GET /mandates/{id}/receipt` (optional)
   *   - `GET /health/mandate`
   *   - `GET /mandates/stats`
   *
   * @param mandateId - Optional mandate ID to look up
   * @returns Combined status result
   */
  async status(mandateId?: string): Promise<StatusResult> {
    // Always fetch health and stats
    const [healthRes, statsRes] = await Promise.all([
      this.transport.get<MandateHealth>("/health/mandate"),
      this.transport.get<MandateStats>("/mandates/stats"),
    ]);

    if (healthRes.status !== 200) {
      throw new OpenClawError(
        `health check failed (${healthRes.status})`,
        healthRes.status,
      );
    }

    const result: StatusResult = {
      health: healthRes.body,
      stats: statsRes.body,
    };

    // Optionally fetch mandate details and receipt
    if (mandateId) {
      const mandateRes = await this.transport.get<MandateResponse>(
        `/mandates/${mandateId}`,
      );
      if (mandateRes.status === 200) {
        result.mandate = mandateRes.body;

        // Try to get receipt if mandate is executed
        if (mandateRes.body.status === "executed") {
          try {
            const receiptRes = await this.transport.get<ExecutionReceipt>(
              `/mandates/${mandateId}/receipt`,
            );
            if (receiptRes.status === 200) {
              result.receipt = receiptRes.body;
            }
          } catch {
            // Receipt not yet available — not an error
          }
        }
      }
    }

    return result;
  }

  // ── linnix_revoke ───────────────────────────────────────────────────────

  /**
   * Revoke an active mandate immediately.
   *
   * Maps to: `DELETE /mandates/{id}`
   *
   * @param mandateId - The mandate ID to revoke
   * @returns Revocation result
   */
  async revoke(mandateId: string): Promise<RevokeResult> {
    const res = await this.transport.delete<unknown>(
      `/mandates/${mandateId}`,
    );

    if (res.status === 204) {
      return { mandate_id: mandateId, revoked: true };
    }

    const errBody = res.body as { error?: string } | null;
    throw new OpenClawError(
      `revoke failed (${res.status}): ${errBody?.error ?? "unknown"}`,
      res.status,
    );
  }

  // ── Tool descriptor for A2A agent card ─────────────────────────────────

  /**
   * Returns the A2A-compatible skill descriptor suitable for inclusion
   * in an agent card's `skills` array.
   */
  static descriptor() {
    return {
      id: "openclaw",
      name: "OpenClaw Kernel Commerce",
      description:
        "Kernel-attested mandate lifecycle for AI agent commerce: " +
        "authorize tasks, check status/receipts, and revoke mandates.",
      tags: [
        "kernel",
        "mandate",
        "receipt",
        "commerce",
        "attestation",
        "ebpf",
      ],
      inputModes: ["application/json"],
      outputModes: ["application/json"],
      tools: [
        {
          name: "linnix_authorize",
          description:
            "Create a kernel-attested mandate authorizing an AI agent " +
            "to execute a specific command. Returns mandate ID, " +
            "enforcement status, and expiry.",
          parameters: {
            type: "object",
            required: ["pid", "args", "ttl_ms"],
            properties: {
              pid: { type: "number", description: "Process ID to authorize" },
              args: {
                type: "array",
                items: { type: "string" },
                description: "Command arguments",
              },
              ttl_ms: {
                type: "number",
                description: "Time-to-live in milliseconds",
              },
              container_id: {
                type: "string",
                description: "Optional container ID for PID namespace translation",
              },
              monitor_only: {
                type: "boolean",
                description: "If true, allow but tag receipts with monitor flag",
              },
              task_id: {
                type: "string",
                description: "Settlement task identifier (triggers commerce policy)",
              },
              max_spend_cents: {
                type: "number",
                description: "Maximum spend in cents for this mandate",
              },
            },
          },
        },
        {
          name: "linnix_status",
          description:
            "Check mandate status, execution receipt, system health, " +
            "and aggregate statistics. Pass mandate_id for specific lookup.",
          parameters: {
            type: "object",
            properties: {
              mandate_id: {
                type: "string",
                description: "Optional mandate ID for specific status lookup",
              },
            },
          },
        },
        {
          name: "linnix_revoke",
          description:
            "Immediately revoke an active mandate, removing kernel " +
            "authorization. Returns confirmation.",
          parameters: {
            type: "object",
            required: ["mandate_id"],
            properties: {
              mandate_id: {
                type: "string",
                description: "The mandate ID to revoke",
              },
            },
          },
        },
      ],
    };
  }
}

// ── Error class ─────────────────────────────────────────────────────────────

export class OpenClawError extends Error {
  readonly statusCode: number;

  constructor(message: string, statusCode: number) {
    super(message);
    this.name = "OpenClawError";
    this.statusCode = statusCode;
  }
}
