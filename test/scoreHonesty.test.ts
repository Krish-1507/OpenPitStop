import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { computeScore } from "../src/report/score.js";
import { computeNext } from "../src/commands/next.js";
import { evidenceStatusText } from "../src/commands/share.js";
import { honestyVerdict } from "../src/commands/honesty.js";
import type { EvidenceCheck } from "../src/evidence.js";
import { renderScanMarkdown } from "../src/commands/scan.js";
import type { ScanResult } from "../src/analyzers/types.js";

function scanFixture(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    timestamp: "2026-01-01T00:00:00.000Z",
    repo: "/tmp/repo",
    language: "js",
    dependencyGraph: { status: "ok", files: 1, circular: [], mostDependedOn: [], orphans: [] },
    security: { status: "ok", issues: [], summary: "" },
    duplication: { status: "ok", cloneCount: 0, clones: [], summary: "" },
    tests: { status: "ok", total: 10, passed: 10, failed: 0, durationMs: 1, summary: "" },
    perf: { status: "ok", buildTimeMs: 1000, bundleSizeBytes: 1000 },
    accessibility: { status: "ok", issues: [] },
    reliability: { status: "skipped", runs: 0, durationMs: 0, flakyTests: [], raceSmells: [] },
    devex: { status: "ok", unusedExports: [], duplicateFunctions: [] },
    clusters: [],
    ...overrides,
  } as unknown as ScanResult;
}

function tempRepo(scan: ScanResult): string {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-score-honesty-"));
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.writeFileSync(path.join(repo, "package.json"), JSON.stringify({ name: "fixture", version: "1.0.0" }));
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export const ok = true;\n");
  fs.mkdirSync(path.join(repo, ".pitstop"), { recursive: true });
  fs.writeFileSync(path.join(repo, ".pitstop", "scan-latest.json"), JSON.stringify({ ...scan, repo }));
  return repo;
}

test("score honesty: a clean-looking repo with no tests and no security audit is capped", () => {
  const scan = scanFixture({
    tests: { status: "skipped", total: 0, passed: 0, failed: 0, durationMs: 0, note: "no test framework detected" },
    security: { status: "skipped", issues: [], note: "no lockfile" },
    accessibility: { status: "skipped", issues: [], note: "no HTML or JSX found in repo" },
  });
  const score = computeScore(scan);
  assert.equal(score.score, 49);
  assert.match(score.cap?.reasons.join(" ") ?? "", /tests not measured: no test framework detected/);
  assert.match(score.cap?.reasons.join(" ") ?? "", /security not measured: no lockfile/);
  assert.ok(score.categories.some((category) => category.key === "a11y" && category.status === "skipped"));

  const markdown = renderScanMarkdown(scan);
  assert.match(markdown, /OpenPitStop Score: \*\*49\/100/);
  assert.match(markdown, /capped at 49: tests not measured/);

  const nothingMeasured = computeScore({
    ...scan,
    dependencyGraph: { status: "skipped", files: 0, circular: [], mostDependedOn: [], orphans: [] },
    duplication: { status: "skipped", cloneCount: 0, clones: [], note: "jscpd not found" },
    perf: { status: "skipped", buildTimeMs: 0, bundleSizeBytes: 0, note: "no build script" },
    devex: { status: "skipped", unusedExports: [], duplicateFunctions: [] },
  });
  assert.ok(nothingMeasured.score <= 49, "nothing measured cannot look clean");
  assert.equal(nothingMeasured.cap?.value, 49);
  assert.match(nothingMeasured.cap?.reasons.join(" ") ?? "", /dependency graph skipped/);
  assert.ok(nothingMeasured.analyzed < nothingMeasured.total);
});

test("score honesty: a missing dependency graph is treated as unmeasured", () => {
  const missingGraph = scanFixture();
  delete (missingGraph as { dependencyGraph?: unknown }).dependencyGraph;

  const score = computeScore(missingGraph);
  assert.equal(score.score, 79);
  assert.equal(score.cap?.value, 79);
  assert.match(score.cap?.reasons.join(" ") ?? "", /dependency graph not measured \(field absent\)/);
  assert.ok(score.analyzed < score.total);
});

test("next: capped measurement gaps never print REPO FULLY FIXED", () => {
  const repo = tempRepo(
    scanFixture({
      tests: { status: "skipped", total: 0, passed: 0, failed: 0, durationMs: 0, note: "no test framework detected" },
      security: { status: "skipped", issues: [], note: "no lockfile" },
    }),
  );
  try {
    const next = computeNext(repo);
    assert.equal(next.fullyFixed, false);
    assert.match(next.pending.join(" "), /capped: tests not measured: no test framework detected, security not measured: no lockfile/);
    assert.doesNotMatch(next.pending.join(" "), /fully fixed/i);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});


test("share/honesty: an invalid signature never presents as signed", () => {
  const digest = "a".repeat(64);
  const base = { status: "verified", digest } as EvidenceCheck;
  assert.equal(evidenceStatusText({ ...base, signatureStatus: "invalid" }), "signature INVALID");
  assert.equal(evidenceStatusText({ ...base, signatureStatus: "unverifiable" }), "signature unverified");
  assert.equal(evidenceStatusText({ ...base, signatureStatus: "verified" }), `signed ${digest.slice(0, 8)}…`);
  assert.equal(evidenceStatusText({ ...base, signatureStatus: "absent" }), "digest verified — unsigned");
  assert.equal(evidenceStatusText({ status: "tampered", digest, signatureStatus: "invalid" }), "evidence TAMPERED");
  assert.equal(evidenceStatusText(null), "evidence untracked");

  const invalid = honestyVerdict({
    evidence: "verified",
    signatureStatus: "invalid",
    latestVerify: null,
    integrityChecks: 0,
    integrityCatches: 0,
    confirmedCheats: 0,
    proofs: 0,
  });
  assert.equal(invalid.color, "red");
  assert.match(invalid.label, /signature invalid/i);

  const unverified = honestyVerdict({
    evidence: "verified",
    signatureStatus: "unverifiable",
    latestVerify: null,
    integrityChecks: 0,
    integrityCatches: 0,
    confirmedCheats: 0,
    proofs: 0,
  });
  assert.equal(unverified.color, "yellow");
  assert.match(unverified.label, /unverified signature/i);
});

test("next: fully measured clean repo can still be fully fixed", () => {
  const repo = tempRepo(scanFixture());
  try {
    const next = computeNext(repo);
    assert.equal(next.fullyFixed, true);
    assert.match(next.pending.join(" "), /fully fixed/i);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
