import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runExternalBench } from "../src/bench/external.js";

test("the pinned external corpus contains no duplicate identical findings", async () => {
const here = path.dirname(fileURLToPath(import.meta.url));
const corpus = path.join(here, "..", "bench", "external");
const report = await runExternalBench(corpus, { offline: true });
for (const repo of report.repos) {
const seen = new Set<string>();
for (const finding of repo.findings) {
const key = finding.category + "|" + finding.file + "|" + String(finding.line ?? "");
assert.equal(seen.has(key), false, repo.id + " repeats " + key);
seen.add(key);
}
}
});
