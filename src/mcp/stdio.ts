import { createInterface, type Interface } from "node:readline";
import type { Readable } from "node:stream";
import { redactText } from "../security/redact.js";

/**
 * Stdio transport for the MCP server. stdout carries only JSON-RPC responses
 * (one per line); the in-process tool functions return values instead of
 * logging, so nothing else reaches the protocol channel. Diagnostics belong
 * on stderr. Input and output are injectable so tests drive the loop without
 * patching globals.
 */
export async function serveStdio(
  handle: (line: string) => Promise<string | null>,
  input: Readable = process.stdin,
  output: { write(chunk: string): unknown } = process.stdout,
): Promise<void> {
  const rl: Interface = createInterface({ input, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let response: string | null;
    try {
      response = await handle(trimmed);
    } catch {
      response = JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32603, message: "Internal error" },
      });
    }
    if (response) output.write(redactText(response) + "\n");
  }
}
