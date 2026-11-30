import assert from "node:assert/strict";
import test from "node:test";
import { isNodeTestScript, nodeTestResult, parseNodeTestSummary } from "../src/analyzers/nodeTest.js";

test("node:test detection accepts the built-in runner and rejects unrelated scripts", () => {
  assert.equal(isNodeTestScript({ scripts: { test: "node --import tsx --test \"test/*.test.ts\"" } }), true);
  assert.equal(isNodeTestScript({ scripts: { test: "node --test" } }), true);
  assert.equal(isNodeTestScript({ scripts: { test: "node --watch --test test.js" } }), true);
  assert.equal(isNodeTestScript({ scripts: { test: "jest" } }), false);
  assert.equal(isNodeTestScript({ scripts: { test: "node scripts/check.js" } }), false);
  assert.equal(isNodeTestScript(null), false);
});

test("node:test summary parses the spec reporter", () => {
  const summary = parseNodeTestSummary("✔ works\nℹ tests 367\nℹ suites 0\nℹ pass 366\nℹ fail 1\n");
  assert.deepEqual(summary, { total: 367, passed: 366, failed: 1 });
});

test("node:test summary parses TAP and rejects output without a summary", () => {
  assert.deepEqual(parseNodeTestSummary("# tests 3\n# pass 3\n# fail 0\n"), { total: 3, passed: 3, failed: 0 });
  assert.equal(parseNodeTestSummary("not a test run"), null);
});

test("node:test result keeps counts and the identified framework", () => {
  assert.deepEqual(nodeTestResult({ total: 2, passed: 1, failed: 1 }, 12), {
    status: "ok",
    framework: "node:test",
    total: 2,
    passed: 1,
    failed: 1,
    durationMs: 12,
  });
});