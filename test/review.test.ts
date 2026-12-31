import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { checkEvidenceFile } from "../src/evidence.js";
import { initRepo, tmpRepo, writeFile } from "./helpers/initRepo.js";
import { readWorkingTreeDiff, type WorkingTreeDiff } from "../src/review/gitDiff.js";
import { buildReviewReport, renderReviewMarkdown, type ReviewCheckInput, type ReviewFinding } from "../src/review/report.js";
import { writeReviewPacket } from "../src/review/persist.js";

function finding(overrides: Partial<ReviewFinding> = {}): ReviewFinding {
  return {
    id: "security-abc123",
    source: "security",
    group: "security",
    category: "command-injection",
    severity: "high",
    confidence: "proven",
    title: "Command injection",
    description: "Dynamic shell command",
    file: "src/app.ts",
    line: 10,
    impact: "Arbitrary command execution",
    reproduction: "pitstop inspect security-abc123",
    suggestedFix: "Use an argv array",
    verification: "Run tests after the fix",
    sourceTool: "static-security",
    reachability: "unknown",
    addressable: true,
    onChangedLine: true,
    ...overrides,
  };
}

function checkInput(findings: ReviewFinding[], skipped: ReviewCheckInput["skipped"] = []): ReviewCheckInput {
  return {
    score: { value: 82, grade: "B", analyzed: 6, total: 6 },
    verification: { verdict: "not-run", items: [] },
    skipped,
    findings: { top: findings.slice(0, 5), all: findings },
  };
}

function diffWith(files: Array<{ path: string; changedLines: Array<[number, number]> }>): WorkingTreeDiff {
  return {
    baseRef: "HEAD",
    baseCommit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    headCommit: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    headBranch: "feature/test",
    files: files.map((file) => ({
      path: file.path,
      status: "modified" as const,
      additions: 3,
      deletions: 1,
      changedLines: file.changedLines,
      untracked: false,
    })),
    additions: files.length * 3,
    deletions: files.length,
  };
}

test("readWorkingTreeDiff sees modified, deleted and untracked files with changed line ranges", () => {
  const repo = initRepo({
    "src/app.ts": "export function run(x: string) {\n  return x;\n}\n",
    "src/old.ts": "export const old = 1;\n",
  });
  try {
    writeFile(repo, "src/app.ts", "export function run(x: string) {\n  const safe = x.trim();\n  return safe;\n}\n");
    fs.rmSync(path.join(repo, "src/old.ts"));
    writeFile(repo, "src/new.ts", "export const a = 1;\nexport const b = 2;\n");

    const diff = readWorkingTreeDiff(repo, "HEAD");
    const byPath = new Map(diff.files.map((file) => [file.path, file]));
    assert.equal(byPath.get("src/app.ts")?.status, "modified");
    assert.equal(byPath.get("src/old.ts")?.status, "deleted");
    assert.equal(byPath.get("src/new.ts")?.status, "added");
    assert.equal(byPath.get("src/new.ts")?.untracked, true);
    assert.deepEqual(byPath.get("src/app.ts")?.changedLines, [[2, 3]]);
    assert.deepEqual(byPath.get("src/new.ts")?.changedLines, [[1, 2]]);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("review packet separates changed-line findings from changed-file findings", () => {
  const diff = diffWith([{ path: "src/app.ts", changedLines: [[10, 12]] }]);
  const report = buildReviewReport({
    repo: "C:/repo",
    diff,
    check: checkInput([
      finding({ id: "on-line", severity: "high", line: 10, onChangedLine: true }),
      finding({ id: "in-file", severity: "low", line: 40, title: "Old issue", onChangedLine: false }),
      finding({ id: "unchanged", file: "src/other.ts", line: 1, onChangedLine: false }),
      finding({ id: "repo-level", file: undefined, line: undefined, onChangedLine: false }),
    ]),
  });

  assert.equal(report.findings.items.length, 2);
  assert.equal(report.findings.onChangedLines, 1);
  assert.equal(report.findings.omittedUnchangedFiles, 2);
  assert.equal(report.findings.items[0]?.id, "on-line");
  assert.equal(report.findings.items[1]?.id, "in-file");
  assert.equal(report.risk.level, "high");

  const markdown = renderReviewMarkdown(report, "abc123");
  assert.match(markdown, /HIGH risk/);
  assert.match(markdown, /changed line/);
  assert.match(markdown, /changed file, not on a modified line/);
  assert.match(markdown, /abc123/);
});

test("review risk is honest when a check was skipped and no changed-file findings exist", () => {
  const diff = diffWith([{ path: "src/app.ts", changedLines: [[1, 2]] }]);
  const unknown = buildReviewReport({
    repo: "C:/repo",
    diff,
    check: checkInput([], [{ area: "Security coverage", reason: "semgrep unavailable" }]),
  });
  assert.equal(unknown.risk.level, "unknown");

  const low = buildReviewReport({ repo: "C:/repo", diff, check: checkInput([]) });
  assert.equal(low.risk.level, "low");
});

test("writeReviewPacket seals JSON evidence and renders a digest-linked Markdown packet", () => {
  const repo = tmpRepo({ "src/app.ts": "export const ok = true;\n" });
  try {
    const report = buildReviewReport({
      repo,
      diff: diffWith([{ path: "src/app.ts", changedLines: [[1, 1]] }]),
      check: checkInput([finding({ line: 1 })]),
      generatedAt: "2026-12-31T10:00:00.000Z",
    });
    const written = writeReviewPacket(repo, report);
    assert.equal(written.artifacts?.jsonPath, ".pitstop/review-2026-12-31T10-00-00-000Z.json");

    const jsonPath = path.join(repo, written.artifacts?.jsonPath ?? "");
    const markdownPath = path.join(repo, written.artifacts?.markdownPath ?? "");
    assert.equal(checkEvidenceFile(jsonPath).status, "verified");
    const markdown = fs.readFileSync(markdownPath, "utf8");
    assert.match(markdown, /Sealed evidence digest/);
    assert.ok(fs.existsSync(path.join(repo, ".pitstop", "review-latest.json")));
    assert.ok(fs.existsSync(path.join(repo, ".pitstop", "review-latest.md")));
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
