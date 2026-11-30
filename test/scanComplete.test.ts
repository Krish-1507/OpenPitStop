import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildScanChecks, persistScan, renderScanMarkdown, runScan } from "../src/commands/scan.js";
import { checkScanReuse } from "../src/scanCache.js";
import type { ScanResult } from "../src/analyzers/types.js";

function emptyScan(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    timestamp: new Date().toISOString(),
    repo: ".",
    language: "js",
    dependencyGraph: { status: "ok", files: 1, circular: [], mostDependedOn: [], orphans: [] },
    security: { status: "ok", issues: [] },
    duplication: { status: "ok", cloneCount: 0, clones: [] },
    tests: { status: "ok", total: 2, passed: 2, failed: 0, durationMs: 1 },
    perf: { status: "skipped", note: "no build script" },
    accessibility: { status: "skipped", note: "no UI files", issues: [] },
    reliability: { status: "ok", runs: 1, durationMs: 1, flakyTests: [], raceSmells: [] },
    devex: { status: "ok", unusedExports: [], duplicateFunctions: [] },
    clusters: [],
    ...overrides,
  };
}

test("check matrix reports failures, attention and skipped work honestly", () => {
  const result = emptyScan({
    security: { status: "ok", issues: [{ type: "xss", severity: "high", description: "x" }] },
    tests: { status: "ok", total: 3, passed: 2, failed: 1, durationMs: 2 },
    dependencyGraph: { status: "ok", files: 2, circular: [["a.ts", "b.ts"]], mostDependedOn: [], orphans: [] },
  });
  const checks = buildScanChecks(result);
  assert.equal(checks.find((check) => check.id === "security")?.status, "failed");
  assert.equal(checks.find((check) => check.id === "tests")?.status, "failed");
  assert.equal(checks.find((check) => check.id === "dependency-graph")?.status, "failed");
  assert.equal(checks.find((check) => check.id === "ledger")?.status, "not-run");
  assert.match(checks.find((check) => check.id === "performance")?.summary ?? "", /no build script/);
  assert.match(checks.find((check) => check.id === "accessibility")?.summary ?? "", /no UI files/);
  assert.equal(checks.some((check) => check.id === "audit"), false);
});

test("reliability is not called clean when no runnable tests exist", () => {
  const checks = buildScanChecks(emptyScan({ tests: { status: "ok", total: 0, passed: 0, failed: 0, durationMs: 0 } }));
  const reliability = checks.find((check) => check.id === "reliability");
  assert.equal(reliability?.status, "skipped");
  assert.match(reliability?.summary ?? "", /no runnable test suite/);
});

test("complete scan never reuses a baseline that predates the audit and check matrix", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-complete-cache-"));
  try {
    persistScan(repo, emptyScan());
    const reuse = checkScanReuse(repo, { complete: true });
    assert.equal(reuse.scan, undefined);
    assert.match(reuse.reason ?? "", /predates the complete audit\/check matrix/);
  } finally {
    try { fs.rmSync(repo, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); }
    catch { /* Windows can retain a handle; the OS temp sweep cleans it. */ }
  }
});

test("complete scan never scores an empty repository as clean", async () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-complete-empty-"));
  try {
    const { result } = await runScan(repo, { complete: true, reliabilityRuns: 1 });
    assert.ok(result.audit);
    assert.equal(result.audit?.coverage.sourceFiles, 0);
    assert.equal(result.checks?.find((check) => check.id === "audit")?.status, "skipped");
    assert.equal(result.checks?.find((check) => check.id === "language")?.status, "skipped");
    const markdown = renderScanMarkdown(result);
    assert.match(markdown, /Scan result: \*\*not scored\*\*/);
    assert.match(markdown, /Engineering Quality Score: \*\*not scored\*\*/);
  } finally {
    try { fs.rmSync(repo, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); }
    catch { /* Windows can retain a handle; the OS temp sweep cleans it. */ }
  }
});

test("complete scan adds the deep audit, checks and Markdown report", async () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-complete-"));
  try {
    fs.writeFileSync(path.join(repo, "package.json"), JSON.stringify({ name: "fixture", version: "1.0.0", private: true }));
    fs.mkdirSync(path.join(repo, "src"));
    fs.writeFileSync(path.join(repo, "src", "app.ts"), "export function add(a: number, b: number): number {\n  return a + b;\n}\n");
    const { result } = await runScan(repo, { complete: true, reliabilityRuns: 1 });
    assert.ok(result.audit);
    assert.equal(result.audit?.mode, "deep");
    assert.ok(result.checks?.some((check) => check.id === "audit"));
    assert.ok(result.checks?.some((check) => check.id === "ledger" && check.status === "not-run"));
    const markdown = renderScanMarkdown(result);
    assert.match(markdown, /# Pitstop scan report/);
    assert.match(markdown, /## Checks/);
    assert.match(markdown, /Engineering Quality Score/);
    assert.match(markdown, /Audit findings/);
  } finally {
    try { fs.rmSync(repo, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); }
    catch { /* Windows can retain a handle on a just-closed audit file; CI and the next temp sweep clean it. */ }
  }
});
