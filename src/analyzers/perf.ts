import fs from "node:fs";
import path from "node:path";
import { commandExists, detectLanguage, dirSize, safeExecAsync } from "./util.js";
import { discoverBuildSystems, genericBuildCommand } from "../projectShape.js";
import { LONG_COMMAND_TIMEOUT_MS } from "../timeouts.js";
import type { PerfResult } from "./types.js";

const WEB_ASSET = /\.(?:js|mjs|cjs|css)$/i;

/**
 * Measure a web build without pretending every byte in `dist/` is JavaScript.
 * Bundles are .js/.mjs/.cjs/.css; images, fonts, PDFs and source maps are in
 * `outputBytes` only. Source maps are excluded from the bundle on purpose:
 * they are debugging artifacts, not bytes the browser executes.
 */
export function measureWebBundle(dir: string): { bundleBytes: number; outputBytes: number } {
  let bundleBytes = 0;
  let outputBytes = 0;
  const stack = [dir];
  while (stack.length > 0) {
    const current = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        stack.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      let size = 0;
      try {
        size = fs.statSync(full).size;
      } catch {
        continue;
      }
      outputBytes += size;
      if (WEB_ASSET.test(entry.name)) bundleBytes += size;
    }
  }
  return { bundleBytes, outputBytes };
}

export async function analyzePerf(repo: string): Promise<PerfResult> {
  const lang = detectLanguage(repo);
  if (lang === "js") return jsPerf(repo);
  if (lang === "go") return nativePerf(repo, "go", ["build", "./..."], null);
  if (lang === "rust") return nativePerf(repo, "cargo", ["build"], null);
  if (lang === "dart") return nativePerf(repo, "flutter", ["build", "web"], "build/web");
  if (lang === "dotnet") return nativePerf(repo, "dotnet", ["build"], "bin");
  if (lang === "swift") return nativePerf(repo, "swift", ["build"], ".build");
  if (lang === "c" || lang === "cpp" || lang === "other") return genericPerf(repo);
  if (lang === "java") {
    if (fs.existsSync(path.join(repo, "pom.xml"))) {
      return nativePerf(repo, "mvn", ["package", "-DskipTests"], "target");
    }
    const gradle = gradleCmd(repo);
    if (gradle) return nativePerf(repo, gradle, ["assemble"], "build/libs");
    return { status: "skipped", note: "no java build tool found (mvn or gradle)" };
  }
  return { status: "skipped", note: "no build command for this language" };
}

/** C/C++ and generic-language repos commonly build through Make, Bazel, Just or Task. */
async function genericPerf(repo: string): Promise<PerfResult> {
  const build = genericBuildCommand(repo);
  if (!build) {
    const systems = discoverBuildSystems(repo);
    return {
      status: "skipped",
      note: systems.length > 0
        ? `build system detected (${systems.map((system) => system.label).join(", ")}); no safe default command — configure one explicitly`
        : "no build command detected",
    };
  }
  if (!commandExists(build.cmd) && !path.isAbsolute(build.cmd)) {
    return { status: "skipped", note: `${build.cmd} not found on PATH (detected ${build.label})` };
  }
  return nativePerf(repo, build.cmd, build.args, build.sizeDir);
}

function gradleCmd(repo: string): string | null {
  const wrapperName = process.platform === "win32" ? "gradlew.bat" : "gradlew";
  const wrapper = path.join(repo, wrapperName);
  if (fs.existsSync(wrapper)) return wrapper;
  return commandExists("gradle") ? "gradle" : null;
}

/**
 * Generic build-timing for non-JS stacks. `sizeDir` is an output directory
 * relative to the repo (measured when it exists) — some toolchains only expose
 * a meaningful build artifact size after the build.
 */
async function nativePerf(
  repo: string,
  cmd: string,
  args: string[],
  sizeDir: string | null,
): Promise<PerfResult> {
  if (!commandExists(cmd) && !path.isAbsolute(cmd)) {
    return { status: "skipped", note: `${cmd} not found on PATH` };
  }
  const start = performance.now();
  const build = await safeExecAsync(cmd, args, repo, 360000);
  if (build.code !== 0) {
    return {
      status: "skipped",
      note: `${cmd} ${args.join(" ")} failed (see stderr)`,
      stderr: build.stderr,
    };
  }
  const buildTimeMs = Math.round(performance.now() - start);

  let bundleSizeBytes: number | undefined;
  let buildOutputSizeBytes: number | undefined;
  if (sizeDir) {
    const outAbs = path.resolve(repo, sizeDir);
    if (fs.existsSync(outAbs)) {
      buildOutputSizeBytes = dirSize(outAbs);
      bundleSizeBytes = buildOutputSizeBytes;
    }
  }

  return {
    status: "ok",
    buildTimeMs,
    bundleSizeBytes,
    buildOutputSizeBytes,
    bundleKind: bundleSizeBytes === undefined ? undefined : "build-output",
  };
}

async function jsPerf(repo: string): Promise<PerfResult> {
  const pkgPath = path.join(repo, "package.json");
  if (!fs.existsSync(pkgPath)) {
    return { status: "skipped", note: "no package.json" };
  }
  let pkg: any = {};
  try {
    pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  } catch {
    return { status: "skipped", note: "unreadable package.json" };
  }
  const buildScript = pkg.scripts?.build;
  if (!buildScript) {
    const workspaces = discoverBuildSystems(repo).filter((system) => system.id === "node-workspaces");
    return {
      status: "skipped",
      note: workspaces.length > 0
        ? "no root build script; workspace builds are declared — run them explicitly or add a root build script"
        : "no build script",
    };
  }

  const start = performance.now();
  const build = await safeExecAsync("npm", ["run", "build"], repo, LONG_COMMAND_TIMEOUT_MS);
  if (build.code !== 0) {
    return {
      status: "skipped",
      note: "build script present but `npm run build` failed (see stderr)",
      stderr: build.stderr,
    };
  }
  const buildTimeMs = Math.round(performance.now() - start);

  let outDir = "dist";
  const tsconfigPath = path.join(repo, "tsconfig.json");
  if (fs.existsSync(tsconfigPath)) {
    try {
      const tc = JSON.parse(fs.readFileSync(tsconfigPath, "utf8"));
      if (typeof tc.compilerOptions?.outDir === "string") {
        outDir = tc.compilerOptions.outDir;
      }
    } catch {
      /* ignore */
    }
  }
  const outAbs = path.resolve(repo, outDir);
  let bundleSizeBytes: number | undefined;
  let buildOutputSizeBytes: number | undefined;
  let bundleKind: "js-css" | "build-output" | undefined;
  if (fs.existsSync(outAbs)) {
    const measured = measureWebBundle(outAbs);
    buildOutputSizeBytes = measured.outputBytes;
    if (measured.bundleBytes > 0) {
      bundleSizeBytes = measured.bundleBytes;
      bundleKind = "js-css";
    } else if (measured.outputBytes > 0) {
      // A static/HTML-only build has no JS/CSS bundle. Fall back to the
      // output directory and label it honestly rather than reporting "0 B".
      bundleSizeBytes = measured.outputBytes;
      bundleKind = "build-output";
    }
  }

  return { status: "ok", buildTimeMs, bundleSizeBytes, buildOutputSizeBytes, bundleKind };
}
