import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { spawnSync } from "node:child_process";

const root = process.cwd();

function help(): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, ["--import", "tsx", path.join(root, "src/cli.ts"), "--help"], {
    cwd: root,
    encoding: "utf8",
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

test("help groups the recommended start, verification and integration paths", () => {
  const result = help();
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Start here/);
  assert.match(result.stdout, /Verify a change/);
  assert.match(result.stdout, /Integrate/);
  assert.match(result.stdout, /pitstop check ship/);
  assert.match(result.stdout, /pitstop review/);
  assert.match(result.stdout, /pitstop mcp/);
});

test("help still exposes every named command", () => {
  const result = help();
  assert.equal(result.status, 0, result.stderr);
  for (const command of ["scan", "verify", "gate", "audit", "check", "review", "flow", "mcp", "install", "report", "bench"]) {
    assert.match(result.stdout, new RegExp("\\b" + command + "\\b"));
  }
});
