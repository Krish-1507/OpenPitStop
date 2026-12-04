import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const workflow = fs.readFileSync(path.join(repo, ".github", "workflows", "release.yml"), "utf8");

test("release workflow attests the exact tarball before npm publish", () => {
  assert.match(workflow, /actions\/attest-build-provenance@v2/);
  assert.match(workflow, /subject-path: \$\{\{ steps\.pack\.outputs\.tarball \}\}/);
  assert.match(workflow, /gh attestation verify "\$\{\{ steps\.pack\.outputs\.tarball \}\}"/);
  assert.match(workflow, /npm publish "\$\{\{ steps\.pack\.outputs\.tarball \}\}" --access public --provenance/);
  assert.match(workflow, /attestations: write/);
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
