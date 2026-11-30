import type { TestsResult } from "./types.js";

/**
 * Node's built-in test runner has no dependency to detect; the package test
 * script is the only honest signal. Only `node ... --test` is recognized so a
 * generic `npm test` is never executed twice or run through a watch mode.
 */
export function isNodeTestScript(pkg: unknown): boolean {
  const script = (pkg as { scripts?: { test?: unknown } } | null)?.scripts?.test;
  if (typeof script !== "string") return false;
  return /(^|\s)node(?:\.exe)?\s/.test(script) && /(^|\s)--test(?:\s|$)/.test(script);
}

export interface NodeTestSummary {
  total: number;
  passed: number;
  failed: number;
}

/** Parse both the spec reporter (`ℹ tests 8`) and TAP (`# tests 8`). */
export function parseNodeTestSummary(stdout: string): NodeTestSummary | null {
  // npm and some CI shells add SGR color escapes around the reporter output.
  const clean = stdout.replace(/\x1b\[[0-9;]*m/g, "");
  const number = (label: string): number | null => {
    const match = clean.match(new RegExp("^(?:#|ℹ)\\s+" + label + "\\s+(\\d+)\\s*$", "m"));
    return match ? Number(match[1]) : null;
  };
  const total = number("tests");
  if (total === null) return null;
  return { total, passed: number("pass") ?? 0, failed: number("fail") ?? 0 };
}

export function nodeTestResult(summary: NodeTestSummary, durationMs: number): TestsResult {
  return {
    status: "ok",
    framework: "node:test",
    total: summary.total,
    passed: summary.passed,
    failed: summary.failed,
    durationMs,
  };
}