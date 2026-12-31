import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { compareScaleRuns, measureScaleTree, runScaleBench } from "../src/bench/scale.js";

test("scale bench reports deterministic scope, counts and issue fingerprints", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-scale-"));
  try {
    fs.writeFileSync(
      path.join(dir, "app.ts"),
      [
        'import express from "express";',
        'import { execSync } from "child_process";',
        "const app = express();",
        'app.get("/search", (req, res) => {',
        "  const q = req.query.q;",
        "  execSync(`grep ${q} files`);",
        "  res.send(q);",
        "});",
        "export default app;",
      ].join("\n"),
    );
    fs.writeFileSync(path.join(dir, "helper.ts"), "export const id = (x: string) => x;\n");

    const tree = measureScaleTree(dir);
    assert.equal(tree.files, 2);
    assert.ok(tree.lines >= 10);
    assert.ok(tree.bytes > 0);

    const a = await runScaleBench(dir, { includeTypeAware: false });
    const b = await runScaleBench(dir, { includeTypeAware: false });
    assert.equal(a.tree.files, tree.files);
    assert.equal(a.staticIssues, b.staticIssues);
    assert.equal(a.taintIssues, b.taintIssues);
    assert.equal(a.penFindings, b.penFindings);
    assert.equal(a.fingerprint, b.fingerprint);
    assert.deepEqual(compareScaleRuns(a, b), { ok: true, differences: [] });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
