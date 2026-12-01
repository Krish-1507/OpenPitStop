import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { computeScore } from "../src/report/score.js";
import { diagnoseFailure } from "../src/verify/stack.js";
import { measureWebBundle } from "../src/analyzers/perf.js";
import { parseNpmAudit, securityDedupeKey } from "../src/analyzers/security.js";
import type { ScanResult } from "../src/analyzers/types.js";

function scoreFixture(verification?: ScanResult["verification"]): ScanResult {
  return {
    timestamp: "2026-01-01T00:00:00.000Z",
    repo: "/tmp/repo",
    language: "js",
    dependencyGraph: { status: "ok", files: 1, circular: [], mostDependedOn: [], orphans: [] },
    security: { status: "ok", issues: [], summary: "" },
    duplication: { status: "skipped", cloneCount: 0, clones: [], summary: "" },
    tests: { status: "ok", total: 10, passed: 10, failed: 0, durationMs: 1, summary: "" },
    perf: { status: "skipped" },
    accessibility: { status: "skipped", issues: [] },
    reliability: { status: "skipped", flakyTests: [], raceSmells: [], runs: 0, durationMs: 0 },
    devex: { status: "skipped", unusedExports: [], duplicateFunctions: [] },
    verification,
    clusters: [],
  } as unknown as ScanResult;
}

test("score: failed typecheck and lint reduce the composite and are visible", () => {
  const clean = computeScore(scoreFixture());
  assert.equal(clean.score, 100);
  assert.equal(clean.categories.some((category) => category.key === "verification"), false);

  const failed = computeScore(
    scoreFixture({
      repo: "/tmp/repo",
      generatedAt: "2026-01-01T00:00:00.000Z",
      layers: [
        {
          id: "typecheck",
          kind: "typecheck",
          command: "tsc --noEmit",
          status: "FAIL",
          exitCode: 1,
          durationMs: 10,
          diagnosis: { category: "type-error", summary: "unused declaration (TS6133)", locations: ["src/a.ts:1"] },
        },
        {
          id: "lint",
          kind: "lint",
          command: "eslint .",
          status: "PASS",
          exitCode: 0,
          durationMs: 10,
        },
      ],
      verdict: "STACK_FAIL",
      reasons: [],
      failedLayers: ["typecheck"],
    }),
  );
  const category = failed.categories.find((item) => item.key === "verification");
  assert.ok(category);
  assert.equal(category.score, 65);
  assert.equal(category.weight, 15);
  assert.ok(failed.score < clean.score);
  assert.match(category.note ?? "", /typecheck failed/);
});

test("score: skipped tests and security cap the headline instead of vanishing", () => {
  const base = scoreFixture();
  const capped = computeScore({
    ...base,
    tests: { status: "skipped", total: 0, passed: 0, failed: 0, durationMs: 0, note: "no test framework detected" },
    security: { status: "skipped", issues: [], note: "no lockfile" },
  });
  assert.equal(capped.score, 49);
  assert.equal(capped.cap?.value, 49);
  assert.match(capped.cap?.reasons.join(" ") ?? "", /tests not measured/);
  assert.match(capped.cap?.reasons.join(" ") ?? "", /security not measured/);
  assert.equal(capped.categories.find((category) => category.key === "tests")?.status, "skipped");
  assert.equal(capped.categories.find((category) => category.key === "security")?.status, "skipped");
  assert.equal(capped.analyzed, 1, "only the dependency graph ran");
  assert.equal(capped.total, capped.categories.length);

  const zeroTests = computeScore({
    ...base,
    tests: { status: "ok", total: 0, passed: 0, failed: 0, durationMs: 0 },
  });
  assert.equal(zeroTests.categories.find((category) => category.key === "tests")?.score, 50);
  assert.equal(zeroTests.cap?.value, 59);
});

test("score: skipped verification is excluded, not counted as a pass", () => {
  const result = computeScore(
    scoreFixture({
      repo: "/tmp/repo",
      generatedAt: "2026-01-01T00:00:00.000Z",
      layers: [
        {
          id: "typecheck",
          kind: "typecheck",
          command: "",
          status: "SKIPPED",
          exitCode: null,
          durationMs: 0,
          skipReason: "no typecheck command",
        },
      ],
      verdict: "STACK_UNPROVEN",
      reasons: [],
      failedLayers: [],
    }),
  );
  const verification = result.categories.find((category) => category.key === "verification");
  assert.equal(verification?.status, "skipped");
  assert.equal(verification?.score, 0);
  assert.equal(result.score, 100, "a skipped optional layer is not counted as a pass or a failure");
});

test("npm audit: every advisory survives repository-level deduplication", () => {
  const report = {
    vulnerabilities: {
      lodash: {
        severity: "high",
        range: "<4.17.21",
        via: [{ title: "Prototype Pollution" }],
        fixAvailable: true,
      },
      minimist: {
        severity: "critical",
        range: "<1.2.6",
        via: [{ title: "Prototype Pollution" }],
        fixAvailable: { name: "minimist", version: "1.2.8" },
      },
      esbuild: {
        severity: "moderate",
        range: "<=0.24.0",
        via: [
          { title: "Development server request" },
          { title: "Arbitrary code execution" },
          "vite",
        ],
        fixAvailable: false,
      },
    },
  };
  const issues = parseNpmAudit(JSON.stringify(report));
  assert.equal(issues.length, 4);
  assert.match(issues[0].description, /lodash: Prototype Pollution/);
  assert.match(issues[0].description, /fix available/);
  assert.match(issues.map((issue) => issue.description).join("\n"), /esbuild: Arbitrary code execution/);
  const deduped = [...new Map(issues.map((issue) => [securityDedupeKey(issue), issue])).values()];
  assert.equal(deduped.length, 4);
  assert.equal(new Set(issues.map((issue) => securityDedupeKey(issue))).size, 4);
});

test("npm audit: same package advisory from two engines deduplicates only when text matches", () => {
  const one = parseNpmAudit(
    JSON.stringify({
      vulnerabilities: { lodash: { severity: "high", via: [{ title: "Prototype Pollution" }] } },
    }),
  )[0];
  assert.ok(one);
  const other = { ...one, sourceTool: "osv-scanner" };
  assert.equal(securityDedupeKey(one), securityDedupeKey(other));
  const different = { ...one, description: "lodash: Command Injection" };
  assert.notEqual(securityDedupeKey(one), securityDedupeKey(different));
});

test("bundle size: JavaScript and CSS only, output size separately", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-bundle-"));
  try {
    fs.mkdirSync(path.join(dir, "assets"));
    fs.writeFileSync(path.join(dir, "assets", "app.js"), Buffer.alloc(1000));
    fs.writeFileSync(path.join(dir, "assets", "app.css"), Buffer.alloc(500));
    fs.writeFileSync(path.join(dir, "assets", "app.js.map"), Buffer.alloc(700));
    fs.writeFileSync(path.join(dir, "report.pdf"), Buffer.alloc(2000));
    const measured = measureWebBundle(dir);
    assert.equal(measured.bundleBytes, 1500);
    assert.equal(measured.outputBytes, 4200);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("diagnosis: TS6133 is an unused declaration, not a signature mismatch", () => {
  const d = diagnoseFailure(
    "typecheck",
    "src/App.tsx(4,7): error TS6133: 'unused' is declared but its value is never read.",
    false,
  );
  assert.match(d.summary, /unused declaration/);
  assert.match(d.summary, /TS6133/);
  assert.doesNotMatch(d.summary, /signature/);
  assert.deepEqual(d.locations, ["src/App.tsx:4:7"]);
});

test("diagnosis: built-in and scoped ESLint rules are both named", () => {
  const builtIn = diagnoseFailure(
    "lint",
    "  4:3  error  'x' is never reassigned. Use 'const' instead  prefer-const\n\n✖ 1 problem (1 error, 0 warnings)",
    false,
  );
  assert.match(builtIn.summary, /prefer-const/);
  const scoped = diagnoseFailure(
    "lint",
    "  9:7  error  'value' is assigned a value but never used  @typescript-eslint/no-unused-vars\n\n✖ 1 problem",
    false,
  );
  assert.match(scoped.summary, /@typescript-eslint\/no-unused-vars/);
});

test("diagnosis: Windows compiler locations keep the drive, line and column", () => {
  const d = diagnoseFailure(
    "typecheck",
    "C:\\repo\\src\\a.ts(4,7): error TS2322: Type 'string' is not assignable to type 'number'.",
    false,
  );
  assert.deepEqual(d.locations, ["C:\\repo\\src\\a.ts:4:7"]);
  assert.match(d.summary, /type mismatch/);
});

test("diagnosis: ESLint Windows paths keep every backslash", () => {
  const d = diagnoseFailure(
    "lint",
    String.raw`C:\proj\src\App.jsx
  4:2  error  unexpected console statement  no-console`,
    false,
  );
  assert.deepEqual(d.locations, [String.raw`C:\proj\src\App.jsx`]);
  assert.match(d.summary, /no-console/);

  const located = diagnoseFailure(
    "lint",
    "C:\\proj\\src\\App.jsx:4:2  error  unexpected console statement  no-console",
    false,
  );
  assert.deepEqual(located.locations, ["C:\\proj\\src\\App.jsx:4:2"]);

  const doubled = diagnoseFailure(
    "typecheck",
    String.raw`src\\components\\Button.tsx(12,5): error TS6133: 'x' is declared but never read.`,
    false,
  );
  assert.deepEqual(doubled.locations, [String.raw`src\\components\\Button.tsx:12:5`]);

  const spaced = diagnoseFailure(
    "typecheck",
    String.raw`D:\KrishJ Web Portfolio\project\src\App.tsx(12,5): error TS2307: Cannot find module 'react'.`,
    false,
  );
  assert.deepEqual(spaced.locations, [String.raw`D:\KrishJ Web Portfolio\project\src\App.tsx:12:5`]);
});

