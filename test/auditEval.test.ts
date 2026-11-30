import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { runAuditEval } from "../src/audit/eval.js";

test("audit evaluation suite: seeded defects, negative controls and report integrity stay green", async () => {
  const evaluation = await runAuditEval(path.resolve("."), { suiteDir: path.resolve("bench/audit") });
  const report = evaluation.report;
  assert.equal(report.pass, true, JSON.stringify(report.scenarios.filter((scenario) => !scenario.passed), null, 2));
  assert.equal(report.scenarios.length, 8);
  assert.equal(report.totals.failed, 0);
  assert.ok(report.totals.precision <= 1);
  // Do not let the suite pass by finding everything: the current seeded run is
  // precision 0.67 with 8/24 unexpected findings. This floor fails a regression
  // that turns most active findings into noise.
  assert.ok(
    report.totals.precision >= 0.6,
    `precision regressed to ${report.totals.precision}: ${report.totals.falsePositives} unexpected of ${report.totals.findings}`,
  );
  assert.ok(
    report.totals.unexpectedRate <= 0.4,
    `unexpected finding rate regressed to ${report.totals.unexpectedRate}`,
  );
  assert.equal(report.totals.recall, 1);
  assert.match(evaluation.markdown, /Unexpected:/);
  assert.ok(report.totals.truePositives >= 10);
  assert.ok(report.scenarios.some((scenario) => scenario.negative.total > 0));
  assert.ok(report.scenarios.some((scenario) => scenario.disclosure.length > 0));
  for (const scenario of report.scenarios) {
    assert.equal(scenario.checks.reportStructure, true, scenario.name + " report");
    assert.equal(scenario.checks.evidenceComplete, true, scenario.name + " evidence");
    assert.equal(scenario.checks.deduplicated, true, scenario.name + " dedup");
    assert.equal(scenario.checks.scoreTraceable, true, scenario.name + " score trace");
    assert.equal(scenario.checks.deterministic, true, scenario.name + " determinism");
    assert.equal(scenario.checks.findingsWithinBudget, true, scenario.name + " budget");
  }
  assert.match(evaluation.markdown, /Evaluation suite/i);
  assert.match(evaluation.markdown, /Limits/i);
});

test("one finding cannot satisfy two positive expectations", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-eval-dup-"));
  const suite = path.join(root, "suite");
  try {
    fs.cpSync(path.resolve("bench/audit/js-seeded-quality"), path.join(suite, "duplicate"), { recursive: true });
    const configPath = path.join(suite, "duplicate", "scenario.json");
    const config = JSON.parse(fs.readFileSync(configPath, "utf8"));
    config.positive.push({ ...config.positive[0] });
    fs.writeFileSync(configPath, JSON.stringify(config, null, 2));
    const evaluation = await runAuditEval(root, { suiteDir: suite });
    const scenario = evaluation.report.scenarios[0];
    assert.equal(scenario.passed, false);
    assert.ok(scenario.positive.matched < scenario.positive.total);
    assert.ok(evaluation.report.totals.recall < 1);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
