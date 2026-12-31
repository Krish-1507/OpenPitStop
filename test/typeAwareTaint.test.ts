import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { analyzeTypeAwareTaint } from "../src/analyzers/typeAwareTaint.js";
import { tmpRepo } from "./helpers/initRepo.js";

function categories(issues: Awaited<ReturnType<typeof analyzeTypeAwareTaint>>["issues"]): string[] {
  return [...new Set(issues.map((issue) => issue.category ?? ""))].sort();
}

test("type-aware taint follows a renamed, request-typed parameter across a module", async () => {
  const root = tmpRepo({
    "app.ts": [
      'import { redirect } from "./redirect.js";',
      "interface Request { query: { url: string } }",
      "interface Response { redirect(target: string): void }",
      "export function handler(httpReq: Request, res: Response) {",
      "  const target = httpReq.query.url;",
      "  redirect(res, target);",
      "}",
    ].join("\n"),
    "redirect.ts": [
      "interface Response { redirect(target: string): void }",
      "export function redirect(res: Response, target: string) {",
      "  res.redirect(target);",
      "}",
    ].join("\n"),
  });
  try {
    const result = await analyzeTypeAwareTaint(root);
    assert.deepEqual(categories(result.issues), ["open-redirect"]);
    assert.equal(result.issues[0].file, "redirect.ts");
    assert.equal(result.issues[0].line, 3);
    assert.equal(result.issues[0].sourceTool, "typescript-checker");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("type-aware taint treats explicit numeric coercion as non-injectable for shell", async () => {
  const root = tmpRepo({
    "app.ts": [
      "interface Request { query: { n: string; raw: string } }",
      "declare function exec(command: string): void;",
      "export function safe(req: Request) {",
      "  const n = Number(req.query.n);",
      '  exec("echo " + n);',
      "}",
    ].join("\n"),
  });
  try {
    assert.deepEqual((await analyzeTypeAwareTaint(root)).issues, []);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("type-aware taint still reports a raw request string at the same sink", async () => {
  const root = tmpRepo({
    "app.ts": [
      "interface Request { query: { raw: string } }",
      "declare function exec(command: string): void;",
      "export function unsafe(req: Request) {",
      "  const n = req.query.raw;",
      '  exec("echo " + n);',
      "}",
    ].join("\n"),
  });
  try {
    const result = await analyzeTypeAwareTaint(root);
    assert.deepEqual(categories(result.issues), ["command-injection"]);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("untyped Express route callbacks seed their first parameter by position", async () => {
  const root = tmpRepo({
    "app.js": [
      "const app = require(\"express\")();",
      'app.get("/go", (request, response) => {',
      "  response.redirect(request.query.next);",
      "});",
    ].join("\n"),
  });
  try {
    const result = await analyzeTypeAwareTaint(root);
    assert.deepEqual(categories(result.issues), ["open-redirect"]);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("type-aware taint does not treat a local variable named request or ctx as a source", async () => {
  const root = tmpRepo({
    "app.ts": [
      "declare function exec(command: string): void;",
      "interface LocalInput { value: string }",
      "export function run(request: LocalInput, ctx: LocalInput) {",
      '  exec("echo " + request.value);',
      '  exec("echo " + ctx.value);',
      "}",
    ].join("\n"),
  });
  try {
    const result = await analyzeTypeAwareTaint(root);
    assert.deepEqual(result.issues, []);
    assert.equal(result.coverage.analyzedFiles, 1);
    assert.equal(result.coverage.truncated, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("type-aware taint reports bounded coverage when oversized files are skipped", async () => {
  const root = tmpRepo({
    "app.ts": [
      "interface Request { query: { raw: string } }",
      "declare function exec(command: string): void;",
      "export function unsafe(req: Request) {",
      '  exec("echo " + req.query.raw);',
      "}",
    ].join("\n"),
    "oversized.ts": "// " + "x".repeat(270 * 1024) + "\n",
  });
  try {
    const result = await analyzeTypeAwareTaint(root);
    assert.deepEqual(categories(result.issues), ["command-injection"]);
    assert.equal(result.coverage.discoveredFiles, 2);
    assert.equal(result.coverage.analyzedFiles, 1);
    assert.equal(result.coverage.skippedLarge, 1);
    assert.equal(result.coverage.truncated, true);
    assert.match(result.note ?? "", /analyzed 1 of 2 eligible files/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
