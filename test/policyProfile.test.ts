import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { loadPolicyProfile, profilePath } from "../src/policy/profile.js";
import { tmpRepo } from "./helpers/initRepo.js";

test("policy profile is optional and the default path is .pitstop/profile.json", () => {
  const repo = tmpRepo({ "src/app.ts": "export const ok = true;\n" });
  try {
    const loaded = loadPolicyProfile(repo);
    assert.equal(loaded.profile, null);
    assert.equal(loaded.displayPath, ".pitstop/profile.json");
    assert.equal(profilePath(repo), path.join(repo, ".pitstop", "profile.json"));
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("valid policy profile loads gate and scan policy", () => {
  const repo = tmpRepo({
    ".pitstop/profile.json": JSON.stringify({
      $schema: "https://example.test/openpitstop-profile.schema.json",
      schemaVersion: 1,
      gate: {
        score: 75,
        strict: true,
        require: ["stack", "stack", "baseline"],
        requireSignature: true,
      },
      scan: { failOn: "high", minScore: 70 },
    }),
  });
  try {
    const loaded = loadPolicyProfile(repo);
    assert.equal(loaded.explicit, false);
    assert.deepEqual(loaded.profile, {
      schemaVersion: 1,
      gate: {
        score: 75,
        strict: true,
        require: ["stack", "baseline"],
        requireSignature: true,
      },
      scan: { failOn: "high", minScore: 70 },
    });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("invalid policy profiles fail with a direct, file-specific error", () => {
  const cases: Array<{ name: string; doc: unknown; pattern: RegExp }> = [
    { name: "wrong version", doc: { schemaVersion: 2 }, pattern: /schemaVersion must be 1/ },
    { name: "unknown root key", doc: { schemaVersion: 1, gates: {} }, pattern: /unknown key\(s\): gates/ },
    { name: "gate score out of range", doc: { schemaVersion: 1, gate: { score: 101 } }, pattern: /gate\.score must be a number from 0 to 100/ },
    { name: "gate require type", doc: { schemaVersion: 1, gate: { require: "stack" } }, pattern: /gate\.require must be an array/ },
    { name: "bad scan failOn", doc: { schemaVersion: 1, scan: { failOn: "severe" } }, pattern: /scan\.failOn must be one of/ },
    { name: "bad scan minScore", doc: { schemaVersion: 1, scan: { minScore: -1 } }, pattern: /scan\.minScore must be a number/ },
  ];
  for (const testCase of cases) {
    const repo = tmpRepo({ ".pitstop/profile.json": JSON.stringify(testCase.doc) });
    try {
      assert.throws(() => loadPolicyProfile(repo), testCase.pattern, testCase.name);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  }
});

test("explicit --profile must exist; custom paths are relative to the repo", () => {
  const repo = tmpRepo({
    "config/pitstop-policy.json": JSON.stringify({ schemaVersion: 1, scan: { failOn: "new" } }),
  });
  try {
    assert.throws(() => loadPolicyProfile(repo, true), /policy profile not found/);
    assert.throws(() => loadPolicyProfile(repo, "missing.json"), /policy profile not found/);
    const loaded = loadPolicyProfile(repo, "config/pitstop-policy.json");
    assert.equal(loaded.explicit, true);
    assert.equal(loaded.displayPath, "config/pitstop-policy.json");
    assert.equal(loaded.profile?.scan?.failOn, "new");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
