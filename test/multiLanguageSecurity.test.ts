import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { analyzeSecurityStatic } from "../src/analyzers/securityStatic.js";
import { isTestPath } from "../src/analyzers/precision.js";
import { tmpRepo } from "./helpers/initRepo.js";

function categoriesFor(files: Record<string, string>): string[] {
  const dir = tmpRepo(files);
  try {
    return analyzeSecurityStatic(dir)
      .map((issue) => issue.category)
      .filter((category): category is string => Boolean(category));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("Rust shell Command::new with a dynamic argument is flagged, direct invocation is not", () => {
  const vulnerable = categoriesFor({
    "src/run.rs": `
use std::process::Command;
fn run(user_input: &str) {
    Command::new("sh").arg("-c").arg(format!("convert {}", user_input)).status().unwrap();
}
`,
  });
  assert.ok(vulnerable.includes("command-injection"), "Rust shell interpolation must be reported");

  const safe = categoriesFor({
    "src/run.rs": `
use std::process::Command;
fn run() {
    Command::new("git").arg("status").status().unwrap();
    Command::new("sh").arg("-c").arg("echo hello").status().unwrap();
}
`,
  });
  assert.ok(!safe.includes("command-injection"), "literal-only Command::new must stay quiet");
});

test("C/C++ system and unbounded string functions are flagged in headers and sources", () => {
  const vulnerable = categoriesFor({
    "src/native.cpp": `
void execute(const char *user_cmd) { system(user_cmd); }
void copy(char *dst, const char *src) { strcpy(dst, src); }
`,
    "src/native.hpp": `
inline void run(const char *cmd) { system(cmd); }
`,
  });
  assert.ok(vulnerable.includes("command-injection"), "dynamic system() must be reported");
  assert.ok(vulnerable.includes("buffer-overflow"), "strcpy() must be reported");

  const safe = categoriesFor({
    "src/safe.cpp": `
void run() { system("ls -la"); }
void copy(char *dst, const char *src) { snprintf(dst, 32, "%s", src); }
`,
  });
  assert.ok(!safe.includes("command-injection"), "literal-only system() must stay quiet");
  assert.ok(!safe.includes("buffer-overflow"), "snprintf() must not be treated as strcpy()");
});

test("Go and Java shell execution with dynamic commands is flagged", () => {
  const go = categoriesFor({
    "cmd/run.go": `
package main
import "os/exec"
func run(userCmd string) { _ = exec.Command("sh", "-c", userCmd).Run() }
`,
  });
  assert.ok(go.includes("command-injection"), "Go sh -c with variable must be reported");

  const goSafe = categoriesFor({
    "cmd/run.go": `
package main
import "os/exec"
func run() { _ = exec.Command("git", "status").Run() }
`,
  });
  assert.ok(!goSafe.includes("command-injection"), "direct Go argv must stay quiet");

  const java = categoriesFor({
    "src/Run.java": `
class Run {
  void run(String userInput) throws Exception {
    Runtime.getRuntime().exec(userInput);
  }
}
`,
  });
  assert.ok(java.includes("command-injection"), "Java Runtime.exec with variable must be reported");

  const kotlin = categoriesFor({
    "src/Run.kt": `
fun run(userInput: String) {
    ProcessBuilder("sh", "-c", userInput).start()
}
`,
  });
  assert.ok(kotlin.includes("command-injection"), "Kotlin ProcessBuilder shell command must be reported");
});

test("common non-JS test naming conventions are recognized", () => {
  for (const file of [
    "src/run_test.go",
    "src/run_test.rs",
    "src/run_test.cpp",
    "src/RunTest.java",
    "src/RunTests.cs",
    "test/run_tests.py",
    "src/run.test.ts",
  ]) {
    assert.equal(isTestPath(file), true, file);
  }
  for (const file of ["src/run.rs", "src/run.cpp", "src/Run.java", "src/run.go"]) {
    assert.equal(isTestPath(file), false, file);
  }
});
