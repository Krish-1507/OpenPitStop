import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { runAudit } from "../src/audit/run.js";

test("audit: a repository with no tests gets a confirmed finding, not 100", async () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-no-tests-"));
  try {
    fs.mkdirSync(path.join(repo, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(repo, "package.json"),
      JSON.stringify({ name: "no-tests", version: "1.0.0", scripts: {} }),
    );
    fs.writeFileSync(path.join(repo, "src", "app.js"), "export function main() { return 1; }\n");
    const audit = await runAudit(repo, { mode: "deep", scope: [], useCache: false, persist: false });
    const finding = audit.report.findings.find((item) => item.rule === "no-tests");
    assert.ok(finding, "expected a repository-level no-tests finding");
    assert.equal(finding.category, "testing");
    assert.equal(finding.severity, "medium");
    assert.equal(finding.confirmation, "confirmed");
    assert.ok(finding.deduction > 0, "the testing deduction must be traceable to the finding");
    const testing = audit.report.score.categories.find((category) => category.category === "testing");
    assert.ok(testing);
    assert.ok((testing.score ?? 100) < 100, "zero tests must not be a perfect testing score");
    assert.equal(audit.report.score.cap?.value, 50);
    assert.match(audit.report.score.cap?.reason ?? "", /no-tests finding caps/);
    assert.ok((audit.report.score.overall ?? 100) <= 50, "a zero-test repository cannot receive a high overall grade");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
