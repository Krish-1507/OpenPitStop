import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { analyzeDependencyGraph, buildEdges } from "../src/analyzers/dependencyGraph.js";
import { tmpRepo as makeTempRepo } from "./helpers/initRepo.js";

test("Go graph resolves module imports to package directories", () => {
const repo = makeTempRepo({
"go.mod": "module example.com/app\n\ngo 1.22\n",
"main.go": "package main\n\nimport (\n  \"fmt\"\n  \"example.com/app/pkg\"\n)\n\nfunc main() { fmt.Println(pkg.X) }\n",
"pkg/util.go": "package pkg\n\nconst X = 1\n",
});
try {
const built = buildEdges(repo);
assert.ok(built);
assert.equal(built.lang, "go");
assert.equal(built.engine, "go-imports");
assert.equal(built.edges.get(path.join(repo, "main.go"))?.size, 1);
const graph = analyzeDependencyGraph(repo);
assert.equal(graph.status, "ok");
assert.equal(graph.files, 2);
assert.deepEqual(graph.orphans, []);
} finally {
fs.rmSync(repo, { recursive: true, force: true });
}
});

test("Go graph ignores standard library and third-party imports", () => {
const repo = makeTempRepo({
"go.mod": "module example.com/app\n",
"main.go": "package main\n\nimport (\n  \"fmt\"\n  \"github.com/gin-gonic/gin\"\n)\n\nfunc main() { fmt.Println(gin.Version) }\n",
"other.go": "package main\n\nconst X = 1\n",
});
try {
const built = buildEdges(repo);
assert.ok(built);
assert.equal(built.edges.get(path.join(repo, "main.go"))?.size, 0);
const graph = analyzeDependencyGraph(repo);
assert.equal(graph.status, "ok");
assert.equal(graph.files, 2);
} finally {
fs.rmSync(repo, { recursive: true, force: true });
}
});

test("Rust graph resolves mod, crate:: and super:: paths", () => {
const repo = makeTempRepo({
"Cargo.toml": "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
"src/main.rs": "mod util;\nmod nested;\nuse crate::util::helper;\n\nfn main() { helper(); nested::run(); }\n",
"src/util.rs": "pub fn helper() {}\n",
"src/nested/mod.rs": "pub mod child;\n\npub fn run() { child::go(); }\n",
"src/nested/child.rs": "pub fn go() {}\n",
"src/legacy.rs": "#[path = \"shared/old.rs\"]\nmod old;\n",
"src/shared/old.rs": "pub fn old() {}\n",
});
try {
const built = buildEdges(repo);
assert.ok(built);
assert.equal(built.lang, "rust");
assert.equal(built.engine, "rust-mods");
assert.equal(built.edges.get(path.join(repo, "src", "main.rs"))?.size, 2);
assert.equal(built.edges.get(path.join(repo, "src", "nested", "mod.rs"))?.size, 1);
assert.equal(built.edges.get(path.join(repo, "src", "legacy.rs"))?.size, 1);
const graph = analyzeDependencyGraph(repo);
assert.equal(graph.status, "ok");
assert.equal(graph.files, 6);
assert.deepEqual(graph.circular, []);
} finally {
fs.rmSync(repo, { recursive: true, force: true });
}
});

test("Rust graph reports a real module cycle", () => {
const repo = makeTempRepo({
"Cargo.toml": "[package]\nname = \"app\"\n",
"src/lib.rs": "pub mod a;\npub mod b;\n",
"src/a.rs": "use crate::b::thing;\npub fn a() { thing(); }\n",
"src/b.rs": "use crate::a::a;\npub fn thing() { a(); }\n",
});
try {
const graph = analyzeDependencyGraph(repo);
assert.equal(graph.status, "ok");
assert.equal(graph.circular.length, 1);
assert.ok(graph.circular[0].some((file) => file.endsWith("a.rs")));
assert.ok(graph.circular[0].some((file) => file.endsWith("b.rs")));
} finally {
fs.rmSync(repo, { recursive: true, force: true });
}
});

test("JS graph: a JSON import is not resolved to a sibling TypeScript file", () => {
const repo = makeTempRepo({
"brand.ts": "import json from './brand.json';\nexport const brand = json;\n",
"brand.json": "{ \"name\": \"x\" }\n",
});
try {
const built = buildEdges(repo);
assert.ok(built);
assert.equal(built.edges.get(path.join(repo, "brand.ts"))?.size, 0);
} finally {
fs.rmSync(repo, { recursive: true, force: true });
}
});
