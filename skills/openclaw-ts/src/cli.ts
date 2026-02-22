#!/usr/bin/env node
// src/cli.ts — OpenClaw skill CLI
//
// Usage:
//   openclaw-skill authorize --pid 1234 --args "/usr/bin/curl,-s,http://api" --ttl 5000
//   openclaw-skill status [--mandate-id <id>]
//   openclaw-skill revoke --mandate-id <id>
//   openclaw-skill descriptor
//
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Linnix-Commercial

import { parseArgs } from "node:util";
import { UdsTransport } from "./transport.js";
import { OpenClawSkill } from "./tools.js";

async function main() {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      socket: { type: "string", short: "s", default: undefined },
      timeout: { type: "string", short: "t", default: "5000" },
      pid: { type: "string" },
      args: { type: "string" },
      ttl: { type: "string", default: "30000" },
      "mandate-id": { type: "string" },
      "task-id": { type: "string" },
      "max-spend": { type: "string" },
      "monitor-only": { type: "boolean", default: false },
      "container-id": { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help || positionals.length === 0) {
    printUsage();
    process.exit(0);
  }

  const command = positionals[0];
  const transport = new UdsTransport({
    socketPath: values.socket,
    timeoutMs: parseInt(values.timeout ?? "5000", 10),
  });
  const skill = new OpenClawSkill(transport);

  try {
    switch (command) {
      case "authorize": {
        const pid = parseInt(values.pid ?? "", 10);
        if (isNaN(pid)) {
          console.error("Error: --pid is required and must be a number");
          process.exit(1);
        }
        const args = (values.args ?? "").split(",").filter(Boolean);
        if (args.length === 0) {
          console.error("Error: --args is required (comma-separated)");
          process.exit(1);
        }
        const ttl = parseInt(values.ttl ?? "30000", 10);
        const result = await skill.authorize(pid, args, ttl, {
          containerId: values["container-id"],
          monitorOnly: values["monitor-only"],
          taskId: values["task-id"],
          maxSpendCents: values["max-spend"]
            ? parseInt(values["max-spend"], 10)
            : undefined,
        });
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case "status": {
        const result = await skill.status(values["mandate-id"]);
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case "revoke": {
        const mandateId = values["mandate-id"];
        if (!mandateId) {
          console.error("Error: --mandate-id is required");
          process.exit(1);
        }
        const result = await skill.revoke(mandateId);
        console.log(JSON.stringify(result, null, 2));
        break;
      }

      case "descriptor": {
        console.log(JSON.stringify(OpenClawSkill.descriptor(), null, 2));
        break;
      }

      case "ping": {
        const ok = await transport.ping();
        console.log(ok ? "OK" : "UNREACHABLE");
        process.exit(ok ? 0 : 1);
        break;
      }

      default:
        console.error(`Unknown command: ${command}`);
        printUsage();
        process.exit(1);
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`Error: ${msg}`);
    process.exit(1);
  }
}

function printUsage() {
  console.log(`
OpenClaw Skill CLI — AI agent mandate management over cognitod UDS

Commands:
  authorize   Create a kernel-attested mandate
  status      Check mandate status, receipt, and system health
  revoke      Revoke an active mandate
  descriptor  Print A2A skill descriptor JSON
  ping        Check cognitod UDS connectivity

Options:
  -s, --socket <path>     Path to cognitod UDS (default: /var/run/linnix/cognitod.sock)
  -t, --timeout <ms>      Request timeout in ms (default: 5000)
  --pid <number>          Process ID (authorize)
  --args <csv>            Comma-separated command args (authorize)
  --ttl <ms>              Mandate TTL in ms (authorize, default: 30000)
  --mandate-id <id>       Mandate ID (status, revoke)
  --task-id <id>          Settlement task ID (authorize)
  --max-spend <cents>     Max spend in cents (authorize)
  --monitor-only          Monitor-only mode (authorize)
  --container-id <id>     Container ID for PID translation (authorize)
  -h, --help              Show this help
`.trim());
}

main();
