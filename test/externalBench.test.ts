import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
assessExternalRepo,
loadExternalCorpus,
runExternalBench,
type ExternalFinding,
type ExternalRepoSpec,
} from "../src/bench/external.js";

function spec(overrides: Partial<ExternalRepoSpec> = {}): ExternalRepoSpec {
return {
id: "fixture",
title: "Fixture",
url: "https://example.invalid/repo",
license: "MIT",
scope: ["src/app.js"],
labels: [
{
class: "code-injection",
file: "src/app.js",
lines: [3],
categories: ["input-validation"],
evidence: "fixture",
},
],
...overrides,
};
}

function finding(overrides: Partial<ExternalFinding> = {}): ExternalFinding {
return { category: "input-validation", file: "src/app.js", line: 3, title: "eval", ...overrides };
}

test("external assess counts a label inside its window and a scoped miss as a false positive", () => {
const result = assessExternalRepo(spec(), [
finding(),
finding({ line: 99 }),
finding({ category: "open-redirect", line: 12 }),
], "abc", 1);
assert.equal(result.truePositives, 1);
assert.equal(result.falsePositives, 2);
assert.equal(result.falseNegatives, 0);
assert.equal(result.precision, 1 / 3);
assert.equal(result.recall, 1);
assert.equal(result.verdict, "partial");
assert.equal(result.falsePositiveFindings.length, 2);
});

test("external assess reports a missed label with null precision when nothing was reported", () => {
const result = assessExternalRepo(spec({ labels: [{ ...spec().labels[0], lines: [10] }] }), [], "abc", 1);
assert.equal(result.truePositives, 0);
assert.equal(result.falseNegatives, 1);
assert.equal(result.precision, null);
assert.equal(result.recall, 0);
assert.equal(result.verdict, "missed");
});

test("external assess ignores findings outside the declared scope", () => {
const result = assessExternalRepo(spec(), [finding(), finding({ file: "test/other.js" })], "abc", 1);
assert.equal(result.outsideScope, 1);
assert.equal(result.falsePositives, 0);
assert.equal(result.verdict, "all-detected");
});

test("external assess reports scope-normalized false positives and per-category stats", () => {
const result = assessExternalRepo(
  spec(),
  [finding(), finding({ category: "open-redirect", line: 12 })],
  "abc",
  1,
  undefined,
  { files: 1, lines: 200, bytes: 4000 },
);
assert.equal(result.scopeFiles, 1);
assert.equal(result.scopeLines, 200);
assert.equal(result.falsePositivesPerKLOC, 5);
const inputValidation = result.byCategory.find((row) => row.category === "input-validation");
assert.ok(inputValidation);
assert.equal(inputValidation.findings, 1);
assert.equal(inputValidation.truePositives, 1);
assert.equal(inputValidation.labels, 1);
assert.equal(inputValidation.detectedLabels, 1);
assert.equal(inputValidation.recall, 1);
const openRedirect = result.byCategory.find((row) => row.category === "open-redirect");
assert.ok(openRedirect);
assert.equal(openRedirect.findings, 1);
assert.equal(openRedirect.falsePositives, 1);
assert.equal(openRedirect.precision, 0);
assert.equal(openRedirect.labels, 0);
assert.equal(openRedirect.recall, null);
});

test("corpus validation rejects a label without categories", () => {
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-ext-corpus-"));
try {
fs.writeFileSync(path.join(dir, "corpus.json"), JSON.stringify({
schemaVersion: 1, corpus: "bad", measuredAt: "2026-12-01", method: "test",
repos: [{ id: "r", title: "R", url: "https://example.invalid", license: "MIT", scope: ["a.js"], labels: [{ class: "x", file: "a.js", categories: [], evidence: "e" }] }],
}));
assert.throws(() => loadExternalCorpus(dir), /categories.*non-empty array/);
} finally {
fs.rmSync(dir, { recursive: true, force: true });
}
});

test("runExternalBench measures a real local checkout through the same static analyzer", async () => {
const root = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-ext-run-"));
try {
const repo = path.join(root, "repo");
fs.mkdirSync(path.join(repo, "src"), { recursive: true });
fs.writeFileSync(path.join(repo, "src", "app.js"), [
"const { exec } = require('child_process');",
"function handler(req, res) {",
"  ex" + "ec('echo ' + req.query.name);",
"  res.end('ok');",
"}",
"module.exports = { handler };",
].join("\n"));
fs.writeFileSync(path.join(root, "corpus.json"), JSON.stringify({
schemaVersion: 1,
corpus: "local-test",
measuredAt: "2026-12-01",
method: "local fixture, same analyzer, no network",
repos: [{
id: "local", title: "Local", url: "https://example.invalid", localPath: repo, license: "MIT",
scope: ["src/app.js"],
labels: [{
class: "command-injection", file: "src/app.js", lines: [3],
categories: ["command-injection"], evidence: "source reading",
}],
}],
}));
const report = await runExternalBench(root);
assert.equal(report.repos.length, 1);
assert.equal(report.repos[0].status, "ok");
assert.equal(report.repos[0].truePositives, 1);
assert.equal(report.repos[0].falsePositives, 0);
assert.equal(report.repos[0].verdict, "all-detected");
assert.equal(report.summary.precision, 1);
assert.equal(report.summary.recall, 1);
assert.equal(report.repos[0].scopeFiles, 1);
assert.ok(report.repos[0].scopeLines > 0);
assert.equal(report.repos[0].falsePositivesPerKLOC, 0);
assert.equal(report.summary.scopeFiles, 1);
assert.equal(report.summary.falsePositivesPerKLOC, 0);
assert.ok(report.summary.byCategory.some((row) => row.category === "command-injection" && row.detectedLabels === 1));
} finally {
fs.rmSync(root, { recursive: true, force: true });
}
});
