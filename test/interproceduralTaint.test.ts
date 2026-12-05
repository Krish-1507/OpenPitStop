import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyzeInterproceduralTaint } from "../src/analyzers/interproceduralTaint.js";

function repo(files: Record<string, string>): string {
const root = fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-taint-"));
for (const [relative, content] of Object.entries(files)) {
const target = path.join(root, relative);
fs.mkdirSync(path.dirname(target), { recursive: true });
fs.writeFileSync(target, content);
}
return root;
}

function categories(issues: ReturnType<typeof analyzeInterproceduralTaint>): string[] {
return [...new Set(issues.map((issue) => issue.category ?? ""))].sort();
}

test("taint crosses an imported helper from a request value", () => {
const root = repo({
"routes/index.js": [
"const { helper } = require('../lib/helper');",
"function handler(req, res) {",
"  const target = req.query.url;",
"  return helper(target, res);",
"}",
"module.exports = { handler };",
].join("\n"),
"lib/helper.js": [
"exports.helper = function helper(target, res) {",
"  return res.redirect(target);",
"};",
].join("\n"),
});
try {
const issues = analyzeInterproceduralTaint(root);
assert.deepEqual(categories(issues), ["open-redirect"]);
assert.equal(issues[0].file, "lib/helper.js");
assert.equal(issues[0].line, 2);
assert.match(issues[0].description, /cross-function taint/);
} finally {
fs.rmSync(root, { recursive: true, force: true });
}
});

test("taint crosses a local helper through a parameter", () => {
const root = repo({
"app.js": [
"function adminLoginSuccess(redirectPage, session, res) {",
"  session.loggedIn = 1;",
"  return res.redirect(redirectPage);",
"}",
"exports.loginHandler = function (req, res) {",
"  const redirectPage = req.body.redirectPage;",
"  return adminLoginSuccess(redirectPage, req.session, res);",
"};",
].join("\n"),
});
try {
const issues = analyzeInterproceduralTaint(root);
assert.deepEqual(categories(issues), ["open-redirect"]);
assert.equal(issues[0].line, 3);
} finally {
fs.rmSync(root, { recursive: true, force: true });
}
});

test("taint finds SSRF/command sinks passed through helpers", () => {
const root = repo({
"app.js": [
"const { fetchThing } = require('./net');",
"const { runThing } = require('./run');",
"exports.handle = function (req, res) {",
"  const url = req.query.url;",
"  fetchThing(url);",
"  runThing(req.body.cmd);",
"  res.end('ok');",
"};",
].join("\n"),
"net.js": "exports.fetchThing = function fetchThing(target) { return fetch(target); };\n",
"run.js": "exports.runThing = function runThing(command) { return exec(command); };\n",
});
try {
const issues = analyzeInterproceduralTaint(root);
assert.deepEqual(categories(issues), ["command-injection", "ssrf"]);
} finally {
fs.rmSync(root, { recursive: true, force: true });
}
});

test("untainted helper calls are not reported", () => {
const root = repo({
"app.js": [
"function helper(value, res) { return res.redirect(value); }",
"exports.handle = function (_req, res) { return helper('/home', res); };",
].join("\n"),
});
try {
assert.deepEqual(analyzeInterproceduralTaint(root), []);
} finally {
fs.rmSync(root, { recursive: true, force: true });
}
});
