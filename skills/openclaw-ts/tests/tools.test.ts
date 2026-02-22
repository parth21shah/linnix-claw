// tests/tools.test.ts — Unit tests for OpenClaw skill
//
// Uses Node.js built-in test runner (node:test) + assert.
// These tests mock the UDS transport to avoid needing a running cognitod.
//
// Run: node --test dist/tests/tools.test.js
//      (after tsc compiles to dist/)
//
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Linnix-Commercial

import { describe, it, mock } from "node:test";
import assert from "node:assert/strict";
import { OpenClawSkill, OpenClawError } from "../src/tools.js";
import { UdsTransport } from "../src/transport.js";
import type {
  MandateResponse,
  MandateHealth,
  MandateStats,
  ExecutionReceipt,
} from "../src/types.js";

// ── Mock transport ──────────────────────────────────────────────────────────

function mockTransport(): UdsTransport {
  return new UdsTransport({ socketPath: "/tmp/test.sock" });
}

function stubGet(
  transport: UdsTransport,
  responses: Map<string, { status: number; body: unknown }>,
) {
  mock.method(transport, "get", async (path: string) => {
    const resp = responses.get(path);
    if (!resp) {
      return { status: 404, body: { error: "not found" } };
    }
    return resp;
  });
}

function stubPost(
  transport: UdsTransport,
  response: { status: number; body: unknown },
) {
  mock.method(transport, "post", async () => response);
}

function stubDelete(
  transport: UdsTransport,
  response: { status: number; body: unknown },
) {
  mock.method(transport, "delete", async () => response);
}

// ── Fixtures ────────────────────────────────────────────────────────────────

const mandateResponse: MandateResponse = {
  id: "m-abc-123",
  key: { pid: 1234, start_time_ns: 9999, cmd_hash: 42 },
  expires_at_ms: Date.now() + 30_000,
  status: "active",
  enforced: true,
  enforcement_mode: "enforce",
};

const mandateHealth: MandateHealth = {
  status: "healthy",
  bpf_lsm_loaded: true,
  enforcement_mode: "enforce",
  map_usage_percent: 5.0,
  siphash_key_set: true,
  reconciliation_interval_secs: 60,
};

const mandateStats: MandateStats = {
  active_count: 3,
  total_created: 10,
  total_expired: 2,
  total_revoked: 1,
  total_executed: 4,
  bpf_map_usage: 3,
  bpf_map_capacity: 1024,
  backpressure_active: false,
};

const executionReceipt: ExecutionReceipt = {
  version: "0.1",
  mandate_id: "m-abc-123",
  agent_did: "did:key:z6MkTest",
  execution: {
    pid: 1234,
    binary: "/usr/bin/curl",
    args_hash: "abc123",
    exit_code: 0,
    duration_ms: 150,
    kernel_boot_id: "boot-id",
  } as never,
  attestation: {
    kernel_boot_id: "boot-id",
    lsm_hook: "bprm_check_security",
    enforcement_mode: "enforce",
  },
  domain: {
    name: "LinnixClaw",
    version: "0.1",
    chain_id: 84532,
    verifying_contract: "0x0000000000000000000000000000000000000000",
    salt: "0x00",
  },
  signature: "0xed25519sig",
  secp256k1_signature: "0xsecp256k1sig",
};

// ── Tests ───────────────────────────────────────────────────────────────────

describe("OpenClawSkill", () => {
  describe("authorize", () => {
    it("creates a mandate and returns AuthorizeResult", async () => {
      const transport = mockTransport();
      stubPost(transport, { status: 201, body: mandateResponse });
      const skill = new OpenClawSkill(transport);

      const result = await skill.authorize(1234, ["/usr/bin/curl", "-s"], 5000);

      assert.equal(result.mandate_id, "m-abc-123");
      assert.equal(result.pid, 1234);
      assert.equal(result.status, "active");
      assert.equal(result.enforced, true);
      assert.equal(result.enforcement_mode, "enforce");
    });

    it("passes optional commerce fields", async () => {
      const transport = mockTransport();
      let capturedBody: unknown;
      mock.method(transport, "post", async (_path: string, body: unknown) => {
        capturedBody = body;
        return { status: 201, body: mandateResponse };
      });
      const skill = new OpenClawSkill(transport);

      await skill.authorize(1234, ["/usr/bin/curl"], 5000, {
        taskId: "task-001",
        maxSpendCents: 500,
        monitorOnly: true,
        containerId: "ctr-abc",
      });

      const req = capturedBody as Record<string, unknown>;
      assert.equal(req.task_id, "task-001");
      assert.equal(req.max_spend_cents, 500);
      assert.equal(req.monitor_only, true);
      assert.equal(req.container_id, "ctr-abc");
    });

    it("throws OpenClawError on non-201", async () => {
      const transport = mockTransport();
      stubPost(transport, {
        status: 503,
        body: { error: "kernel_enforcement_unavailable" },
      });
      const skill = new OpenClawSkill(transport);

      await assert.rejects(
        () => skill.authorize(1234, ["/usr/bin/curl"], 5000),
        (err: Error) => {
          assert(err instanceof OpenClawError);
          assert.equal((err as OpenClawError).statusCode, 503);
          assert(err.message.includes("kernel_enforcement_unavailable"));
          return true;
        },
      );
    });

    it("throws on backpressure (429)", async () => {
      const transport = mockTransport();
      stubPost(transport, {
        status: 429,
        body: { error: "mandate map backpressure active" },
      });
      const skill = new OpenClawSkill(transport);

      await assert.rejects(
        () => skill.authorize(1234, ["/usr/bin/curl"], 5000),
        (err: Error) => {
          assert(err instanceof OpenClawError);
          assert.equal((err as OpenClawError).statusCode, 429);
          return true;
        },
      );
    });
  });

  describe("status", () => {
    it("returns health and stats without mandate_id", async () => {
      const transport = mockTransport();
      stubGet(
        transport,
        new Map([
          ["/health/mandate", { status: 200, body: mandateHealth }],
          ["/mandates/stats", { status: 200, body: mandateStats }],
        ]),
      );
      const skill = new OpenClawSkill(transport);

      const result = await skill.status();

      assert.equal(result.health.status, "healthy");
      assert.equal(result.health.bpf_lsm_loaded, true);
      assert.equal(result.stats.active_count, 3);
      assert.equal(result.stats.total_created, 10);
      assert.equal(result.mandate, undefined);
      assert.equal(result.receipt, undefined);
    });

    it("includes mandate and receipt when mandate_id provided", async () => {
      const transport = mockTransport();
      const executed = { ...mandateResponse, status: "executed" as const };
      stubGet(
        transport,
        new Map<string, { status: number; body: unknown }>([
          ["/health/mandate", { status: 200, body: mandateHealth }],
          ["/mandates/stats", { status: 200, body: mandateStats }],
          ["/mandates/m-abc-123", { status: 200, body: executed }],
          ["/mandates/m-abc-123/receipt", { status: 200, body: executionReceipt }],
        ]),
      );
      const skill = new OpenClawSkill(transport);

      const result = await skill.status("m-abc-123");

      assert.deepEqual(result.mandate, executed);
      assert.equal(result.receipt?.mandate_id, "m-abc-123");
      assert.equal(result.receipt?.signature, "0xed25519sig");
    });

    it("throws on health check failure", async () => {
      const transport = mockTransport();
      stubGet(
        transport,
        new Map([
          ["/health/mandate", { status: 503, body: { error: "not ready" } }],
          ["/mandates/stats", { status: 200, body: mandateStats }],
        ]),
      );
      const skill = new OpenClawSkill(transport);

      await assert.rejects(
        () => skill.status(),
        (err: Error) => {
          assert(err instanceof OpenClawError);
          assert.equal((err as OpenClawError).statusCode, 503);
          return true;
        },
      );
    });
  });

  describe("revoke", () => {
    it("returns confirmation on 204", async () => {
      const transport = mockTransport();
      stubDelete(transport, { status: 204, body: null });
      const skill = new OpenClawSkill(transport);

      const result = await skill.revoke("m-abc-123");

      assert.equal(result.mandate_id, "m-abc-123");
      assert.equal(result.revoked, true);
    });

    it("throws on non-204", async () => {
      const transport = mockTransport();
      stubDelete(transport, {
        status: 404,
        body: { error: "mandate not found" },
      });
      const skill = new OpenClawSkill(transport);

      await assert.rejects(
        () => skill.revoke("m-nonexistent"),
        (err: Error) => {
          assert(err instanceof OpenClawError);
          assert.equal((err as OpenClawError).statusCode, 404);
          return true;
        },
      );
    });
  });

  describe("descriptor", () => {
    it("returns a valid A2A skill descriptor", () => {
      const desc = OpenClawSkill.descriptor();

      assert.equal(desc.id, "openclaw");
      assert.equal(desc.name, "OpenClaw Kernel Commerce");
      assert.equal(desc.tools.length, 3);

      const toolNames = desc.tools.map((t) => t.name);
      assert.deepEqual(toolNames, [
        "linnix_authorize",
        "linnix_status",
        "linnix_revoke",
      ]);

      // Verify authorize tool has required params
      const authTool = desc.tools[0];
      assert.deepEqual(authTool.parameters.required, [
        "pid",
        "args",
        "ttl_ms",
      ]);

      // Verify revoke tool has required params
      const revokeTool = desc.tools[2];
      assert.deepEqual(revokeTool.parameters.required, ["mandate_id"]);
    });
  });
});

describe("UdsTransport", () => {
  it("uses default socket path", () => {
    const t = new UdsTransport();
    assert.equal(t.socketPath, "/var/run/linnix/cognitod.sock");
    assert.equal(t.timeoutMs, 5_000);
  });

  it("accepts custom options", () => {
    const t = new UdsTransport({
      socketPath: "/tmp/custom.sock",
      timeoutMs: 10_000,
    });
    assert.equal(t.socketPath, "/tmp/custom.sock");
    assert.equal(t.timeoutMs, 10_000);
  });
});
