import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const workflow = fs.readFileSync(path.join(repo, ".github", "workflows", "release.yml"), "utf8");
const prWorkflow = fs.readFileSync(path.join(repo, ".github", "workflows", "pitstop.yml"), "utf8");

test("release workflow attests the exact tarball before npm publish", () => {
  assert.match(workflow, /actions\/attest-build-provenance@v2/);
  assert.match(workflow, /subject-path: \$\{\{ steps\.pack\.outputs\.tarball \}\}/);
  assert.match(workflow, /gh attestation verify "\$\{\{ steps\.pack\.outputs\.tarball \}\}"/);
  assert.match(workflow, /npm publish "\$\{\{ steps\.pack\.outputs\.tarball \}\}" --access public --provenance/);
  assert.match(workflow, /attestations: write/);
});


test("PR workflow scans before it generates SARIF so the report is not empty", () => {
  const ci = prWorkflow.indexOf("run: node dist/cli.js ci");
  const scan = prWorkflow.indexOf("run: node dist/cli.js scan .");
  const report = prWorkflow.indexOf("run: node dist/cli.js report . --sarif");
  const upload = prWorkflow.indexOf("upload-sarif@v3");
  assert.ok(ci > 0, "diagnostic ci step exists");
  assert.ok(scan > ci, "scan runs after the read-only ci step");
  assert.ok(report > scan, "report runs after scan wrote evidence");
  assert.ok(upload > report, "SARIF upload runs after report");
});

test("PR workflow does not let a fork token fail the comment step", () => {
  const start = prWorkflow.indexOf("name: Post / update OpenPitStop CI comment");
  const end = prWorkflow.indexOf("uses: actions/github-script@v7", start);
  const comment = prWorkflow.slice(start, end);
  assert.match(comment, /if: github\.event\.pull_request\.head\.repo\.full_name == github\.repository/);
  assert.match(comment, /continue-on-error: true/);
});

test("release workflow builds before tests that invoke the built CLI", () => {
  const typecheck = workflow.indexOf("run: npm run typecheck");
  const build = workflow.indexOf("run: npm run build");
  const test = workflow.indexOf("run: npm test");
  assert.ok(typecheck > 0 && build > typecheck && test > build);
});

test("release workflow uses npm trusted publishing without a long-lived token", () => {
  assert.match(workflow, /id-token: write/);
  assert.match(workflow, /node-version: 24/);
  assert.match(workflow, /npm install -g npm@latest/);
  assert.doesNotMatch(workflow, /NPM_TOKEN|NODE_AUTH_TOKEN/);
});

test("release workflow still skips an already-published version", () => {
  assert.match(workflow, /already-published=true/);
  assert.match(workflow, /already-published != 'true'/);
});

test("release workflow publishes only after the remote attestation verifies", () => {
  const verify = workflow.indexOf("gh attestation verify");
  const publish = workflow.indexOf('npm publish "');
  assert.ok(verify > 0, "attestation verification exists");
  assert.ok(publish > verify, "npm publish comes after attestation verification");
});
