import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyzeTypeAwareTaint } from "../src/analyzers/typeAwareTaint.js";

function repo(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-type-aware-"));
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(root, relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content);
  }
  return root;
}

function categories(issues: Awaited<ReturnType<typeof analyzeTypeAwareTaint>>["issues"]): string[] {
  return [...new Set(issues.map((issue) => issue.category ?? ""))].sort();
}

test("type-aware taint follows a renamed, request-typed parameter across a module", async () => {
  const root = repo({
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
  const root = repo({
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
  const root = repo({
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
  const root = repo({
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
