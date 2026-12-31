#!/usr/bin/env node
/**
 * adoption-check.mjs — repeatable distribution checks for a release candidate.
 * Verifies the package metadata, documentation entry points, built CLI version
 * and (unless --no-pack) the actual tarball contents. It does not fetch from
 * the registry or publish anything.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

export function runAdoptionCheck({ root = path.resolve(here, ".."), runPack = true } = {}) {
  const failures = [];
  const passes = [];
  const check = (label, ok, detail) => {
    if (ok) passes.push(`${label}: ${detail}`);
    else failures.push(`${label}: ${detail}`);
  };
  const at = (rel) => path.join(root, rel);

  let pkg;
  try {
    pkg = JSON.parse(fs.readFileSync(at("package.json"), "utf8"));
  } catch (error) {
    return { ok: false, passes, failures: [`package.json: unreadable (${error.message})`] };
  }

  check("package name", pkg.name === "openpitstop", String(pkg.name));
  check("bin pitstop", pkg.bin?.pitstop === "dist/cli.js", String(pkg.bin?.pitstop));
  check("bin openpitstop", pkg.bin?.openpitstop === "dist/cli.js", String(pkg.bin?.openpitstop));
  check("engines node >=22", String(pkg.engines?.node ?? "").includes(">=22"), String(pkg.engines?.node));
  for (const field of ["dist", "README.md", "LICENSE", "NOTICE", "docs/benchmark.md", "docs/real-world-readiness.md", "docs/review.md", "docs/policy-profile.md", "docs/mcp.md"]) {
    check(`files includes ${field}`, Array.isArray(pkg.files) && pkg.files.includes(field), "package.json files");
  }

  const readme = fs.existsSync(at("README.md")) ? fs.readFileSync(at("README.md"), "utf8") : "";
  check("README install command", readme.includes("npm install -g openpitstop"), "npm install -g openpitstop");
  check("README npx command", readme.includes("npx openpitstop"), "npx openpitstop");
  check("README reality check link", /reality check/i.test(readme), "reality check section referenced");
  check("LICENSE present", fs.existsSync(at("LICENSE")), "LICENSE");

  const cliPath = at("dist/cli.js");
  check("built CLI present", fs.existsSync(cliPath), "dist/cli.js (run npm run build)");
  if (fs.existsSync(cliPath)) {
    const CLI_PROBE_TIMEOUT_MS = 20_000;
    const v = spawnSync(process.execPath, [cliPath, "--version"], { encoding: "utf8", timeout: CLI_PROBE_TIMEOUT_MS });
    check("CLI --version", v.status === 0 && v.stdout.trim() === pkg.version, `${v.stdout.trim() || v.stderr.trim()}`);
  }

  if (runPack) {
    const npmPrefix = process.env.npm_execpath
      ? { cmd: process.execPath, argv: [process.env.npm_execpath] }
      : (() => {
          const candidate = path.join(path.dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js");
          return fs.existsSync(candidate)
            ? { cmd: process.execPath, argv: [candidate] }
            : { cmd: process.platform === "win32" ? "npm.cmd" : "npm", argv: [] };
        })();
    const packed = spawnSync(npmPrefix.cmd, [...npmPrefix.argv, "pack", "--dry-run", "--json"], {
      cwd: root,
      encoding: "utf8",
      timeout: 60_000,
      shell: npmPrefix.cmd.endsWith(".cmd"),
    });
    if (packed.status !== 0) {
      check("npm pack --dry-run", false, (packed.stderr || packed.stdout || "failed").trim());
    } else {
      let files = [];
      try {
        const parsed = JSON.parse(packed.stdout);
        files = (parsed[0]?.files ?? []).map((f) => f.path);
      } catch (error) {
        check("npm pack --dry-run JSON", false, error.message);
      }
      if (files.length) {
        for (const required of ["dist/cli.js", "README.md", "LICENSE", "NOTICE", "docs/benchmark.md", "docs/real-world-readiness.md", "docs/review.md", "docs/policy-profile.md", "docs/mcp.md"]) {
          check(`tarball includes ${required}`, files.includes(required), "packed file list");
        }
        const forbidden = files.filter((f) => /^node_modules\/|^\.pitstop\/|(^|\/)\.env($|\.)|\.tmp$/.test(f));
        check("tarball excludes local state", forbidden.length === 0, forbidden.length ? forbidden.join(", ") : "none");
      }
    }
  }

  return { ok: failures.length === 0, passes, failures };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const runPack = !process.argv.includes("--no-pack");
  const result = runAdoptionCheck({ runPack });
  if (process.argv.includes("--json")) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    for (const line of result.passes) console.log(`ok   ${line}`);
    for (const line of result.failures) console.log(`FAIL ${line}`);
    console.log(result.ok ? `\nadoption check passed (${result.passes.length} checks)` : `\nadoption check failed (${result.failures.length})`);
  }
  process.exitCode = result.ok ? 0 : 1;
}
