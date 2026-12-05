import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const script = path.resolve(process.cwd(), "scripts/release-check.mjs");

function fixture(pkgVersion: string, lockVersion: string, changelogVersion: string | null): string {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-release-"));
  fs.writeFileSync(path.join(repo, "package.json"), JSON.stringify({ name: "openpitstop", version: pkgVersion }, null, 2));
  fs.writeFileSync(
    path.join(repo, "package-lock.json"),
    JSON.stringify({ name: "openpitstop", version: lockVersion, packages: { "": { name: "openpitstop", version: lockVersion } } }, null, 2),
  );
  fs.writeFileSync(
    path.join(repo, "CHANGELOG.md"),
    changelogVersion === null ? "# Changelog\n" : "# Changelog\n\n## [" + changelogVersion + "] - 2026-12-01\n",
  );
  return repo;
}

function run(tag: string, repo: string): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [script, tag, repo], { encoding: "utf8" });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

test("release check accepts a tag that matches package, lockfile and changelog", () => {
  const repo = fixture("2.3.4", "2.3.4", "2.3.4");
  try {
    const result = run("v2.3.4", repo);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /matches package\.json, package-lock\.json and CHANGELOG\.md/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("release check rejects a tag that does not match the package version", () => {
  const repo = fixture("2.3.4", "2.3.4", "2.3.4");
  try {
    const result = run("v2.3.5", repo);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /does not match package\.json version 2\.3\.4/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("release check rejects a lockfile that is out of sync", () => {
  const repo = fixture("2.3.4", "2.3.3", "2.3.4");
  try {
    const result = run("v2.3.4", repo);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /package-lock\.json is not in sync/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("release check rejects a missing changelog section", () => {
  const repo = fixture("2.3.4", "2.3.4", null);
  try {
    const result = run("v2.3.4", repo);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /CHANGELOG\.md has no ## \[2\.3\.4\] section/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("release check rejects malformed release versions", () => {
  const repo = fixture("2.3", "2.3", "2.3");
  try {
    const result = run("v2.3", repo);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /not a valid release version/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
