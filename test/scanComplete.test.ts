import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { buildScanChecks, evaluateScanGate, persistScan, renderScanMarkdown, runScan } from "../src/commands/scan.js";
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

test("CI gate is opt-in, checks severities, failed checks and minimum score", () => {
  const audit = {
    coverage: { sourceFiles: 4 },
    score: { overall: 72 },
    findings: [
      { severity: "critical", lifecycle: "new", rule: "sql-injection", location: { file: "src/db.ts", line: 12 } },
      { severity: "low", lifecycle: "suppressed", rule: "long-line", location: { file: "src/a.ts", line: 1 } },
    ],
  } as any;
  const result = emptyScan({
    audit,
    checks: [
      { id: "tests", label: "Tests", status: "failed", summary: "1 failed" },
      { id: "audit", label: "Audit", status: "passed", summary: "72/100" },
    ],
  });

  assert.equal(evaluateScanGate(result, {}).passed, true);
  const severity = evaluateScanGate(result, { failOn: "high" });
  assert.equal(severity.passed, false);
  assert.match(severity.reasons.join("\n"), /active audit finding/);
  assert.match(severity.reasons.join("\n"), /failed or errored check/);
  assert.match(renderScanMarkdown({ ...result, audit: undefined, gate: severity }), /## CI gate/);

  const score = evaluateScanGate(result, { minScore: 80 });
  assert.equal(score.passed, false);
  assert.match(score.reasons.join("\n"), /Engineering Quality Score is 72/);

  const clean = emptyScan({ audit: { ...audit, findings: [] }, checks: [] });
  assert.equal(evaluateScanGate(clean, { failOn: "low" }).passed, true);
  assert.equal(evaluateScanGate(clean, { minScore: 70 }).passed, true);
});

test("scan CLI applies the gate to exit status and sealed JSON", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-gate-"));
  try {
    fs.writeFileSync(path.join(repo, "README.md"), "# empty fixture\n");
    const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
    const tsx = new URL("../node_modules/tsx/dist/loader.mjs", import.meta.url).href;
    const run = spawnSync(
      process.execPath,
      ["--import", tsx, cli, "scan", repo, "--min-score", "80", "--json"],
      { encoding: "utf8", timeout: 120000, windowsHide: true },
    );
    assert.equal(run.status, 1, run.stderr || run.stdout);
    const payload = JSON.parse(run.stdout) as ScanResult;
    assert.equal(payload.gate?.passed, false);
    assert.match(payload.gate?.reasons.join("\n") ?? "", /cannot be enforced/);
    assert.ok(fs.existsSync(path.join(repo, ".pitstop", "scan-latest.json")));
  } finally {
    try { fs.rmSync(repo, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch { /* Windows handle */ }
  }
});

test("minimum score fails closed when no auditable source exists", () => {
  const audit = { coverage: { sourceFiles: 0 }, score: { overall: 100 }, findings: [] } as any;
  const gate = evaluateScanGate(emptyScan({ audit }), { minScore: 80 });
  assert.equal(gate.passed, false);
  assert.match(gate.reasons.join("\n"), /cannot be enforced/);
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
