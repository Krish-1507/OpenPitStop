import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { discoverLanguages } from "../src/languages/discovery.js";

test("language discovery reports generic source languages without claiming a parser", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-generic-language-"));
  try {
    fs.writeFileSync(path.join(repo, "Main.scala"), "object Main { def main(args: Array[String]): Unit = println(\"hi\") }\n");
    fs.writeFileSync(path.join(repo, "app.py"), "print(\"hi\")\n");
    const found = discoverLanguages(repo);
    const ids = found.languages.map((language) => language.id).sort();
    assert.deepEqual(ids, ["other", "python"]);
    const other = found.languages.find((language) => language.id === "other");
    assert.ok(other);
    assert.equal(other.files, 1);
    assert.match(other.evidence.join(" "), /Scala/);
  } finally {
    try { fs.rmSync(repo, { recursive: true, force: true }); } catch { /* best effort on Windows */ }
  }
});
