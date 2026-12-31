import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { checkEvidence, sealRedacted } from "../src/evidence.js";
import { createMcpHandler } from "../src/mcp/protocol.js";
import { serveStdio } from "../src/mcp/stdio.js";
import { loadPenLatest, persistPen } from "../src/pen/store.js";
import { REDACTED, redactDeep, redactText } from "../src/security/redact.js";
import type { PenResult } from "../src/pen/types.js";

const AWS = "AKIA0123456789ABCDEF";
const GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
const STRIPE = "sk_live_" + "A1b2C3d4E5f6G7h8I9j0";
const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuv";
const EMAIL = "alice@example.com";
const CARD = "4242 4242 4242 4242";

test("redactText masks credentials and PII while preserving ordinary prose", () => {
  const text = [
    `const x = 42; // ordinary code`,
    `authorization: Bearer live-token`,
    `aws=${AWS}`,
    `github=${GH}`,
    `stripe=${STRIPE}`,
    `jwt=${JWT}`,
    `db=https://admin:hunter2@db.internal/app`,
    `contact=${EMAIL}`,
    `card=${CARD}`,
    `ssn=123-45-6789`,
    `-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----`,
  ].join("\n");

  const out = redactText(text);
  for (const secret of [AWS, GH, STRIPE, JWT, EMAIL, "4242 4242 4242 4242", "123-45-6789", "hunter2", "MIIEowIBAAKCAQEA", "live-token"]) {
    assert.ok(!out.includes(secret), `leaked ${secret}: ${out}`);
  }
  assert.match(out, /const x = 42/);
  assert.match(out, /\[redacted/);
});

test("redactText leaves Luhn-invalid digit sequences readable", () => {
  const out = redactText("order=1234 5678 9012 3456");
  assert.match(out, /1234 5678 9012 3456/);
});

test("redactDeep masks sensitive keys and nested strings without mutating the input", () => {
  const original = {
    repo: "demo",
    stdout: `Authorization: Bearer ${STRIPE}`,
    headers: { authorization: "Bearer abc", cookie: "sid=123", "x-api-key": "plain-short" },
    aws: { accessKeyId: "short-id", secretAccessKey: "short-secret" },
    items: [{ password: "hunter2", note: `mail ${EMAIL}` }],
  };
  const deep = redactDeep(original);
  const serialized = JSON.stringify(deep);

  for (const secret of [STRIPE, "Bearer abc", "sid=123", "plain-short", "short-id", "short-secret", "hunter2", EMAIL]) {
    assert.ok(!serialized.includes(secret), `leaked ${secret}: ${serialized}`);
  }
  assert.equal(deep.headers.authorization, REDACTED);
  assert.equal(deep.aws.secretAccessKey, REDACTED);
  assert.equal(deep.repo, "demo");
  assert.equal(original.headers.authorization, "Bearer abc");
  assert.match(original.stdout, new RegExp(STRIPE));
});

test("redactDeep marks cycles instead of hanging or overflowing", () => {
  const node: Record<string, unknown> = { name: "root" };
  node.self = node;
  const out = redactDeep(node) as Record<string, unknown>;
  assert.equal(out.name, "root");
  assert.equal(out.self, "[Circular]");
});

test("sealRedacted seals the redacted copy and verifies", () => {
  const doc = {
    repo: "demo",
    env: { API_KEY: AWS },
    stdout: `login with ${EMAIL}`,
  };
  const sealed = sealRedacted(doc, "redaction test");
  assert.equal(checkEvidence(sealed).status, "verified");
  assert.ok(!JSON.stringify(sealed).includes(AWS));
  assert.ok(!JSON.stringify(sealed).includes(EMAIL));
  assert.match(doc.stdout, new RegExp(EMAIL));
});

test("persisted pen evidence and reloads never retain raw secrets", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-redact-"));
  try {
    const result: PenResult = {
      timestamp: new Date().toISOString(),
      repo,
      mode: "pen",
      staticEnabled: true,
      dynamicEnabled: false,
      dynamic: { status: "skipped", routesProbed: 0, attacks: 0, bootMs: 0, durationMs: 0, outboundEvents: 0 },
      packages: [],
      findings: [{
        id: "pen-static-12345678",
        source: "pen-static",
        type: "hardcoded-secret",
        severity: "critical",
        confidence: "proven",
        title: `AWS access key committed to source`,
        description: `AWS access key found in config.js:1 (${AWS})`,
        file: path.join(repo, "config.js"),
        line: 1,
        repro: `sed -n "1p" "config.js"`,
      }],
      summary: { critical: 1, high: 0, medium: 0, low: 0, info: 0, proven: 1, indicated: 0, heuristic: 0 },
    };
    const { file } = persistPen(repo, result);
    const raw = fs.readFileSync(file, "utf8");
    assert.ok(!raw.includes(AWS));
    assert.ok(raw.includes(REDACTED) || raw.includes("[redacted-aws-key]"));
    assert.equal(checkEvidence(JSON.parse(raw)).status, "verified");
    const loaded = loadPenLatest(repo);
    assert.ok(loaded);
    assert.ok(!JSON.stringify(loaded).includes(AWS));
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("MCP responses and tool errors are redacted at the protocol boundary", async () => {
  const handler = createMcpHandler({
    serverInfo: { name: "test", version: "1.0.0" },
    tools: [
      {
        name: "echo",
        description: "echo with secrets",
        inputSchema: { type: "object", properties: {} },
        handler: () => ({ text: `aws ${AWS} mail ${EMAIL}`, token: "plain" }),
      },
      {
        name: "boom",
        description: "throw with a secret",
        inputSchema: { type: "object", properties: {} },
        handler: () => { throw new Error(`failed with ${GH}`); },
      },
    ],
  });
  const call = async (name: string) => {
    const response = await handler(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name } }));
    assert.ok(response);
    return JSON.parse(response);
  };
  const ok = await call("echo");
  const okText = ok.result.content[0].text;
  assert.ok(!okText.includes(AWS));
  assert.ok(!okText.includes(EMAIL));
  assert.equal(JSON.parse(okText).token, REDACTED);
  const failed = await call("boom");
  const failedText = failed.result.content[0].text;
  assert.equal(failed.result.isError, true);
  assert.ok(!failedText.includes(GH));
});

test("MCP stdio transport redacts responses and contains handler failures", async () => {
  const { Readable } = await import("node:stream");
  const input = Readable.from([JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) + "\n\n"]);
  let raw = "";
  await serveStdio(
    async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result: { text: `aws ${AWS}` } }),
    input,
    { write: (chunk: string) => { raw += chunk; } },
  );
  assert.ok(!raw.includes(AWS));
  assert.ok(raw.includes("[redacted"));

  let failed = "";
  await serveStdio(
    async () => { throw new Error(`leaked ${GH}`); },
    Readable.from(["{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"]),
    { write: (chunk: string) => { failed += chunk; } },
  );
  assert.ok(!failed.includes(GH));
  const parsed = JSON.parse(failed);
  assert.equal(parsed.error.code, -32603);
});
