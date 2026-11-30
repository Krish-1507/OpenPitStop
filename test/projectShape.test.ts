import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { discoverBuildSystems, discoverWorkspaces, genericBuildCommand, workspaceTestCommand } from "../src/projectShape.js";
import { discoverTestLayers } from "../src/commands/test.js";
import { buildUnderstanding } from "../src/understand/index.js";

function fixture(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "pitstop-shape-"));
}

function write(file: string, text: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

function cleanup(repo: string): void {
  try { fs.rmSync(repo, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); }
  catch { /* Windows can retain a handle; the OS temp sweep cleans it. */ }
}

test("npm workspaces are discovered and give a monorepo test command", () => {
  const repo = fixture();
  try {
    write(path.join(repo, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }));
    write(path.join(repo, "packages", "api", "package.json"), JSON.stringify({ name: "api", scripts: { test: "node -e \"process.exit(0)\"" } }));
    write(path.join(repo, "packages", "web", "package.json"), JSON.stringify({ name: "web" }));

    const workspaces = discoverWorkspaces(repo);
    assert.equal(workspaces?.manager, "npm");
    assert.deepEqual(workspaces?.packages, ["packages/api", "packages/web"]);

    const command = workspaceTestCommand(repo);
    assert.equal(command?.cmd, "npm");
    assert.deepEqual(command?.args, ["test", "--workspaces", "--if-present"]);
    assert.deepEqual(command?.packages, ["packages/api"]);

    const layers = discoverTestLayers(repo);
    const unit = layers.find((layer) => layer.layer === "unit");
    assert.equal(unit?.cmd, "npm");
    assert.match(unit?.runner ?? "", /1 package with tests/);
  } finally {
    cleanup(repo);
  }
});

test("pnpm workspace YAML is read without executing a package manager", () => {
  const repo = fixture();
  try {
    write(path.join(repo, "package.json"), JSON.stringify({ name: "root", private: true }));
    write(path.join(repo, "pnpm-workspace.yaml"), "packages:\n  - apps/*\n  - \"!apps/legacy\"\n");
    write(path.join(repo, "apps", "api", "package.json"), JSON.stringify({ name: "api", scripts: { test: "node -e \"process.exit(0)\"" } }));
    write(path.join(repo, "apps", "legacy", "package.json"), JSON.stringify({ name: "legacy", scripts: { test: "exit 1" } }));

    const workspaces = discoverWorkspaces(repo);
    assert.equal(workspaces?.manager, "pnpm");
    assert.deepEqual(workspaces?.packages, ["apps/api"]);
    const command = workspaceTestCommand(repo);
    assert.equal(command?.cmd, "pnpm");
    assert.deepEqual(command?.args, ["-r", "--if-present", "test"]);
  } finally {
    cleanup(repo);
  }
});

test("custom build systems are reported and only safe defaults are executable", () => {
  const repo = fixture();
  try {
    write(path.join(repo, "Makefile"), "all:\n\t@echo all\n\nbuild:\n\t@mkdir -p build && echo ok > build/out\n");
    const systems = discoverBuildSystems(repo);
    assert.equal(systems.find((system) => system.id === "make")?.command, "make build");
    assert.deepEqual(genericBuildCommand(repo), { cmd: "make", args: ["build"], sizeDir: "build", label: "make build" });
  } finally {
    cleanup(repo);
  }

  const cmake = fixture();
  try {
    write(path.join(cmake, "CMakeLists.txt"), "cmake_minimum_required(VERSION 3.20)\nproject(x C)\n");
    const systems = discoverBuildSystems(cmake);
    assert.equal(systems.find((system) => system.id === "cmake")?.command, undefined);
    assert.equal(genericBuildCommand(cmake), null);
  } finally {
    cleanup(cmake);
  }
});

test("Yarn workspaces only get a recursive test command when every package has tests", () => {
  const repo = fixture();
  try {
    write(path.join(repo, "package.json"), JSON.stringify({ name: "root", private: true, packageManager: "yarn@1.22.0", workspaces: ["packages/*"] }));
    write(path.join(repo, "yarn.lock"), "# yarn lockfile v1\n");
    write(path.join(repo, "packages", "api", "package.json"), JSON.stringify({ name: "api", scripts: { test: "node -e \"process.exit(0)\"" } }));
    write(path.join(repo, "packages", "web", "package.json"), JSON.stringify({ name: "web", scripts: { test: "node -e \"process.exit(0)\"" } }));

    const command = workspaceTestCommand(repo);
    assert.equal(command?.cmd, "yarn");
    assert.deepEqual(command?.args, ["workspaces", "run", "test"]);

    write(path.join(repo, "packages", "web", "package.json"), JSON.stringify({ name: "web" }));
    assert.equal(workspaceTestCommand(repo), null);
  } finally {
    cleanup(repo);
  }
});

test("Bazel markers are detected without inventing a project-specific command", () => {
  const repo = fixture();
  try {
    write(path.join(repo, "MODULE.bazel"), "module(name = \"demo\")\n");
    assert.equal(discoverBuildSystems(repo).find((system) => system.id === "bazel")?.source, "MODULE.bazel");
    assert.deepEqual(genericBuildCommand(repo), { cmd: "bazel", args: ["build", "//..."], sizeDir: null, label: "bazel build //..." });
  } finally {
    cleanup(repo);
  }
});

test("understanding exposes workspace and build-system evidence", () => {
  const repo = fixture();
  try {
    write(path.join(repo, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"], scripts: { build: "node -e \"process.exit(0)\"" } }));
    write(path.join(repo, "packages", "api", "package.json"), JSON.stringify({ name: "api", scripts: { test: "node -e \"process.exit(0)\"" } }));
    write(path.join(repo, "Makefile"), "build:\n\t@echo ok\n");
    const understanding = buildUnderstanding(repo);
    assert.equal(understanding.workspaces?.packages.length, 1);
    assert.equal(understanding.verificationCommands.test, "npm test --workspaces --if-present");
    assert.ok(understanding.buildSystems?.some((system) => system.id === "node"));
    assert.ok(understanding.buildSystems?.some((system) => system.id === "make"));
  } finally {
    cleanup(repo);
  }
});
