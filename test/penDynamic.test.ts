import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  penMarker,
  penOptionsFromEnv,
  penProbeHeaders,
  runDynamicLocal,
  sanitizePenAppEnv,
} from "../src/pen/dynamic.js";
import { applyStaticProof } from "../src/pen/proof.js";
import type { PenFinding } from "../src/pen/types.js";

const staticFinding = (type = "ssrf"): PenFinding => ({
  id: "static-1",
  source: "pen-static",
  type,
  severity: "high",
  confidence: "heuristic",
  title: "static finding",
  description: "static finding",
  file: "src/app.ts",
  line: 1,
});

const dynFinding = (type: string, confidence: "proven" | "indicated"): PenFinding => ({
  id: "dyn-1",
  source: "pen-dynamic",
  type,
  severity: "high",
  confidence,
  title: "dynamic finding",
  description: "dynamic finding",
  route: "/api",
  method: "POST",
});

test("penMarker is deterministic per seed and changes across seeds", () => {
  assert.equal(penMarker("alpha"), penMarker("alpha"));
  assert.notEqual(penMarker("alpha"), penMarker("beta"));
  assert.match(penMarker("pitstop"), /^gpn[0-9a-f]{10}$/);
  assert.equal(penMarker("pitstop"), "gpn913be13c30");
});

test("penMarker stays stable when no explicit seed is supplied", () => {
  const opts = penOptionsFromEnv({});
  assert.deepEqual(opts, {});
  assert.equal(penMarker(opts.seed || "pitstop"), penMarker("pitstop"));
});

test("penProbeHeaders trims credentials and omits blanks", () => {
  assert.deepEqual(penProbeHeaders(), {});
  assert.deepEqual(penProbeHeaders({ authorization: "  ", cookie: "" }), {});
  assert.deepEqual(penProbeHeaders({ authorization: " Bearer abc ", cookie: " sid=1 " }), {
    Authorization: "Bearer abc",
    Cookie: "sid=1",
  });
});

test("penOptionsFromEnv reads seed and credentials", () => {
  assert.deepEqual(
    penOptionsFromEnv({
      PITSTOP_PEN_SEED: " run-7 ",
      PITSTOP_PEN_AUTHORIZATION: "Bearer t",
      PITSTOP_PEN_COOKIE: "sid=9",
    }),
    { seed: "run-7", auth: { authorization: "Bearer t", cookie: "sid=9" } },
  );
  assert.deepEqual(penOptionsFromEnv({ PITSTOP_PEN_COOKIE: " sid=9 " }), {
    auth: { cookie: "sid=9" },
  });
});

test("dynamic pen refuses to run outside the OS-isolated sandbox", async () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-dynamic-guard-"));
  const previous = process.env.PITSTOP_OS_SANDBOX;
  delete process.env.PITSTOP_OS_SANDBOX;
  try {
    const outcome = await runDynamicLocal(repo, [], {});
    assert.equal(outcome.status, "aborted");
    assert.match(outcome.note ?? "", /OS-isolated Docker sandbox/);
  } finally {
    if (previous === undefined) delete process.env.PITSTOP_OS_SANDBOX;
    else process.env.PITSTOP_OS_SANDBOX = previous;
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("app environment strips credentials and host control variables", () => {
  const clean = sanitizePenAppEnv({
    PATH: "/usr/bin",
    HOME: "/home/tester",
    LANG: "en_US.UTF-8",
    NODE_ENV: "production",
    PITSTOP_PEN_COOKIE: "sid=host-secret",
    PITSTOP_OS_SANDBOX: "docker",
    NODE_OPTIONS: "--require=./host-hook.js",
    STRIPE_SECRET_KEY: "sk_live_secret",
    API_KEY: "api-secret",
    RAZORPAY_KEY_ID: "rzp_live_secret",
    DATABASE_PASSWORD: "db-secret",
    AWS_ACCESS_KEY_ID: "AKIA-secret",
    SESSION_SECRET: "session-secret",
  });
  assert.deepEqual(clean, {
    PATH: "/usr/bin",
    HOME: "/home/tester",
    LANG: "en_US.UTF-8",
    NODE_ENV: "production",
  });
});

test("applyStaticProof distinguishes proven, indicated, unproven and not-tested", () => {
  const proven = applyStaticProof([staticFinding("ssrf")], {
    status: "ok",
    findings: [dynFinding("ssrf", "proven")],
  });
  assert.equal(proven.findings[0].confidence, "proven");
  assert.equal(proven.findings[0].runtimeProof, "proven");
  assert.deepEqual(proven.summary, { proven: 1, indicated: 0, unproven: 0, notTested: 0 });

  const indicated = applyStaticProof([staticFinding("sql-injection")], {
    status: "ok",
    findings: [dynFinding("sql-injection", "indicated")],
  });
  assert.equal(indicated.findings[0].confidence, "indicated");
  assert.equal(indicated.findings[0].runtimeProof, "indicated");

  const unproven = applyStaticProof([staticFinding("xss-sink")], {
    status: "ok",
    findings: [],
  });
  assert.equal(unproven.findings[0].runtimeProof, "unproven");
  assert.equal(unproven.findings[0].confidence, "heuristic");

  const notTested = applyStaticProof([staticFinding("ssrf")], {
    status: "aborted",
    note: "app did not boot",
    findings: [],
  });
  assert.equal(notTested.findings[0].runtimeProof, "not-tested");
  assert.match(notTested.findings[0].runtimeNote ?? "", /app did not boot/);
});
