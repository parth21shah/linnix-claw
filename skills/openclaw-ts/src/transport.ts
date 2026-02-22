// src/transport.ts — Unix Domain Socket transport for cognitod
//
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Linnix-Commercial

import { connect, type Socket } from "node:net";
import { Buffer } from "node:buffer";

/** Default cognitod UDS path (matches cognitod config.rs default). */
export const DEFAULT_UDS_PATH = "/var/run/linnix/cognitod.sock";

export interface TransportOptions {
  /** Path to cognitod Unix domain socket. */
  socketPath?: string;
  /** Request timeout in milliseconds. Default: 5000. */
  timeoutMs?: number;
}

/**
 * Low-level UDS HTTP/1.1 client for cognitod.
 *
 * Sends bare HTTP/1.1 requests over the Unix socket without pulling
 * in a full HTTP library. Keeps each request atomic (connect → send →
 * read → close) for simplicity; connection pooling can be added later.
 */
export class UdsTransport {
  readonly socketPath: string;
  readonly timeoutMs: number;

  constructor(opts?: TransportOptions) {
    this.socketPath = opts?.socketPath ?? DEFAULT_UDS_PATH;
    this.timeoutMs = opts?.timeoutMs ?? 5_000;
  }

  /**
   * Send an HTTP request over the UDS and return the parsed JSON body.
   */
  async request<T>(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<{ status: number; body: T }> {
    const payload = body !== undefined ? JSON.stringify(body) : undefined;

    const lines: string[] = [
      `${method} ${path} HTTP/1.1`,
      `Host: localhost`,
      `Connection: close`,
      `Accept: application/json`,
    ];

    if (payload) {
      lines.push(`Content-Type: application/json`);
      lines.push(`Content-Length: ${Buffer.byteLength(payload)}`);
    }
    lines.push("", ""); // blank line = end of headers
    const rawRequest = lines.join("\r\n") + (payload ?? "");

    return new Promise<{ status: number; body: T }>((resolve, reject) => {
      const sock: Socket = connect({ path: this.socketPath });
      const chunks: Buffer[] = [];
      let settled = false;

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          sock.destroy();
          reject(new Error(`UDS request timed out after ${this.timeoutMs}ms`));
        }
      }, this.timeoutMs);

      sock.on("connect", () => {
        sock.write(rawRequest);
      });

      sock.on("data", (chunk: Buffer) => {
        chunks.push(chunk);
      });

      sock.on("end", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);

        try {
          const raw = Buffer.concat(chunks).toString("utf-8");
          const { status, body: jsonBody } = parseHttpResponse<T>(raw);
          resolve({ status, body: jsonBody });
        } catch (err) {
          reject(err);
        }
      });

      sock.on("error", (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(
          new Error(
            `UDS connection to ${this.socketPath} failed: ${err.message}`,
          ),
        );
      });
    });
  }

  /** GET helper. */
  async get<T>(path: string): Promise<{ status: number; body: T }> {
    return this.request<T>("GET", path);
  }

  /** POST helper. */
  async post<T>(
    path: string,
    body: unknown,
  ): Promise<{ status: number; body: T }> {
    return this.request<T>("POST", path, body);
  }

  /** DELETE helper. */
  async delete<T>(path: string): Promise<{ status: number; body: T }> {
    return this.request<T>("DELETE", path);
  }

  /** Check connectivity by requesting health endpoint. */
  async ping(): Promise<boolean> {
    try {
      const res = await this.get<unknown>("/health/mandate");
      return res.status >= 200 && res.status < 300;
    } catch {
      return false;
    }
  }
}

// ── HTTP response parser ────────────────────────────────────────────────────

/**
 * Minimal HTTP/1.1 response parser.
 *
 * Splits on the first `\r\n\r\n` to separate headers from body,
 * extracts the status code, and JSON-parses the body.
 */
function parseHttpResponse<T>(raw: string): { status: number; body: T } {
  const headerEnd = raw.indexOf("\r\n\r\n");
  if (headerEnd === -1) {
    throw new Error("Malformed HTTP response: no header/body separator");
  }

  const headerSection = raw.substring(0, headerEnd);
  const bodySection = raw.substring(headerEnd + 4);

  // Parse status line: "HTTP/1.1 200 OK"
  const statusLine = headerSection.split("\r\n")[0];
  const statusMatch = statusLine.match(/^HTTP\/[\d.]+ (\d+)/);
  if (!statusMatch) {
    throw new Error(`Malformed status line: ${statusLine}`);
  }
  const status = parseInt(statusMatch[1], 10);

  // Handle chunked transfer encoding
  const isChunked =
    headerSection.toLowerCase().includes("transfer-encoding: chunked");
  const jsonStr = isChunked ? dechunk(bodySection) : bodySection.trim();

  // Handle empty body (204 No Content, etc.)
  if (!jsonStr || jsonStr.length === 0) {
    return { status, body: null as unknown as T };
  }

  try {
    const body = JSON.parse(jsonStr) as T;
    return { status, body };
  } catch {
    // Return raw string wrapped if JSON parse fails
    return { status, body: jsonStr as unknown as T };
  }
}

/** Decode chunked transfer encoding. */
function dechunk(raw: string): string {
  const parts: string[] = [];
  let remaining = raw;

  while (remaining.length > 0) {
    const lineEnd = remaining.indexOf("\r\n");
    if (lineEnd === -1) break;

    const sizeStr = remaining.substring(0, lineEnd).trim();
    const chunkSize = parseInt(sizeStr, 16);
    if (isNaN(chunkSize) || chunkSize === 0) break;

    const chunkStart = lineEnd + 2;
    const chunkEnd = chunkStart + chunkSize;
    parts.push(remaining.substring(chunkStart, chunkEnd));
    remaining = remaining.substring(chunkEnd + 2); // skip trailing \r\n
  }

  return parts.join("");
}
