#!/usr/bin/env node
/**
 * release-check.mjs — fail a release before npm sees a tag that does not match
 * the package. Verifies the pushed tag, package.json, package-lock.json and
 * CHANGELOG.md agree. Read-only and dependency-free so it can run before
 * `npm ci` in a release workflow.
 */
import fs from "node:fs";
import path from "node:path";

const [tag, repoArg = "."] = process.argv.slice(2);

function fail(message) {
  console.error("release-check: " + message);
  process.exit(1);
}

if (!tag || !tag.startsWith("v")) {
  fail("usage: node scripts/release-check.mjs vX.Y.Z [repo]");
}

const repo = path.resolve(repoArg);
const read = (file) => fs.readFileSync(path.join(repo, file), "utf8");
const pkg = JSON.parse(read("package.json"));
const lock = JSON.parse(read("package-lock.json"));
const version = String(pkg.version ?? "");

if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
  fail("package.json version is not a valid release version: " + JSON.stringify(version));
}

if (tag !== "v" + version) {
  fail("tag " + tag + " does not match package.json version " + version);
}

if (lock.version !== version || lock.packages?.[""]?.version !== version) {
  fail("package-lock.json is not in sync with package.json " + version);
}

const changelog = read("CHANGELOG.md");
if (!changelog.includes("## [" + version + "]")) {
  fail("CHANGELOG.md has no ## [" + version + "] section");
}

console.log("release-check: " + tag + " matches package.json, package-lock.json and CHANGELOG.md (" + version + ")");
