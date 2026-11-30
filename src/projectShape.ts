import fs from "node:fs";
import path from "node:path";

/**
 * Repository shape detection that does not assume a root npm project.
 *
 * Real repositories are often monorepos, and many do not expose a root
 * `npm test`/`npm run build` script. This module only reads files on disk:
 * it never installs, builds or guesses that a command is safe to run.
 */

export type NodePackageManager = "npm" | "yarn" | "pnpm" | "bun";

export interface WorkspaceInfo {
  manager: NodePackageManager;
  /** Workspace globs as declared by the repository, normalized for display. */
  patterns: string[];
  /** Package directories that actually contain a package.json. */
  packages: string[];
  /** True when the scan or the package list hit a bound; the list is incomplete. */
  truncated?: boolean;
}

export interface BuildSystemInfo {
  id: string;
  label: string;
  /** Repository-relative marker file that established the detection. */
  source: string;
  /** A safe default command. Omitted when configuration is required first. */
  command?: string;
}

export interface WorkspaceTestCommand {
  manager: NodePackageManager;
  cmd: string;
  args: string[];
  packages: string[];
  runner: string;
}

export interface GenericBuildCommand {
  cmd: string;
  args: string[];
  sizeDir: string | null;
  label: string;
}

const IGNORE_DIRS = new Set([
  "node_modules", ".git", "dist", "build", "coverage", ".next", ".nuxt",
  ".turbo", ".cache", ".venv", "venv", "__pycache__", ".pytest_cache",
  "target", "vendor", "Pods", ".gradle", ".idea", ".pitstop", "bower_components",
]);

const MAX_PACKAGE_SCAN = 5000;
const MAX_WORKSPACE_PACKAGES = 500;

function readText(file: string): string {
  try { return fs.readFileSync(file, "utf8").replace(/^\uFEFF/, ""); } catch { return ""; }
}

function readJson(file: string): any {
  try { return JSON.parse(readText(file)); } catch { return null; }
}

/** Lockfiles win over a packageManager field because they describe what is actually installed. */
export function detectPackageManager(repo: string): NodePackageManager {
  if (fs.existsSync(path.join(repo, "pnpm-lock.yaml")) || fs.existsSync(path.join(repo, "pnpm-workspace.yaml"))) return "pnpm";
  if (fs.existsSync(path.join(repo, "yarn.lock"))) return "yarn";
  if (fs.existsSync(path.join(repo, "bun.lockb")) || fs.existsSync(path.join(repo, "bun.lock"))) return "bun";
  const pkg = readJson(path.join(repo, "package.json"));
  const declared = typeof pkg?.packageManager === "string" ? pkg.packageManager.split("@")[0] : "";
  if (declared === "pnpm" || declared === "yarn" || declared === "bun") return declared;
  return "npm";
}

/** All directories containing a package.json, bounded and symlink-safe. */
function walkPackageDirs(repo: string): { dirs: string[]; truncated: boolean } {
  const found: string[] = [];
  const stack: string[] = [repo];
  let visited = 0;
  while (stack.length > 0 && visited < MAX_PACKAGE_SCAN) {
    const dir = stack.pop()!;
    visited++;
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    if (entries.some((entry) => entry.isFile() && entry.name === "package.json")) {
      const relative = path.relative(repo, dir).replace(/\\/g, "/");
      if (relative) found.push(relative);
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (entry.name.startsWith(".") || IGNORE_DIRS.has(entry.name)) continue;
      stack.push(path.join(dir, entry.name));
    }
  }
  return { dirs: found.sort(), truncated: stack.length > 0 };
}

function expandBraces(pattern: string): string[] {
  const match = pattern.match(/\{([^{}]+)\}/);
  if (!match) return [pattern];
  const out: string[] = [];
  for (const choice of match[1].split(",")) {
    out.push(...expandBraces(pattern.slice(0, match.index) + choice.trim() + pattern.slice((match.index ?? 0) + match[0].length)));
  }
  return out;
}

function globToRegExp(pattern: string): RegExp {
  let source = "";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        if (pattern[i + 2] === "/") { source += "(?:.*/)?"; i += 2; }
        else { source += ".*"; i += 1; }
      } else source += "[^/]*";
    } else if (ch === "?") {
      source += ".";
    } else {
      source += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp("^" + source + "$");
}

function workspacePatterns(repo: string): { patterns: string[]; manager: NodePackageManager } {
  const patterns = new Set<string>();
  const manager = detectPackageManager(repo);
  const pkg = readJson(path.join(repo, "package.json"));
  const declared = pkg?.workspaces;
  const fromPackage = Array.isArray(declared) ? declared : Array.isArray(declared?.packages) ? declared.packages : [];
  for (const pattern of fromPackage) if (typeof pattern === "string") patterns.add(pattern);

  // pnpm keeps workspace globs in YAML; parse only the simple `packages:` list.
  const pnpmYaml = readText(path.join(repo, "pnpm-workspace.yaml"));
  if (pnpmYaml) {
    let inPackages = false;
    for (const raw of pnpmYaml.split(/\r?\n/)) {
      const line = raw.replace(/#.*$/, "").trimEnd();
      const key = line.match(/^packages:\s*\[(.*)\]\s*$/);
      if (key) {
        for (const value of key[1].split(",")) {
          const clean = value.trim().replace(/^["\']|["\']$/g, "");
          if (clean) patterns.add(clean);
        }
        inPackages = false;
        continue;
      }
      if (/^packages:\s*$/.test(line)) { inPackages = true; continue; }
      if (inPackages) {
        const item = line.match(/^\s*-\s*(.+)$/);
        if (item) patterns.add(item[1].trim().replace(/^["\']|["\']$/g, ""));
        else if (/^\S/.test(line)) inPackages = false;
      }
    }
  }

  const lerna = readJson(path.join(repo, "lerna.json"));
  if (Array.isArray(lerna?.packages)) {
    for (const pattern of lerna.packages) if (typeof pattern === "string") patterns.add(pattern);
  }

  const rush = readJson(path.join(repo, "rush.json"));
  if (Array.isArray(rush?.projects)) {
    for (const project of rush.projects) {
      if (typeof project?.projectFolder === "string") patterns.add(project.projectFolder);
    }
  }

  // Nx can use these conventional roots without declaring package.json workspaces.
  if (patterns.size === 0 && fs.existsSync(path.join(repo, "nx.json"))) {
    patterns.add("apps/*");
    patterns.add("libs/*");
  }

  return { patterns: [...patterns].map(normalizePattern).filter(Boolean), manager };
}

function normalizePattern(pattern: string): string {
  return pattern.trim().replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "");
}

/**
 * Read workspace declarations from package.json, pnpm-workspace.yaml,
 * lerna.json and rush.json. Missing declarations return null; a declaration
 * with no matching packages is returned with an empty package list.
 */
export function discoverWorkspaces(repo: string): WorkspaceInfo | null {
  const { patterns, manager } = workspacePatterns(path.resolve(repo));
  if (patterns.length === 0) return null;
  const walked = walkPackageDirs(path.resolve(repo));
  const packageDirs = walked.dirs;
  const positive = patterns.filter((pattern) => !pattern.startsWith("!"));
  const negative = patterns.filter((pattern) => pattern.startsWith("!")).map((pattern) => normalizePattern(pattern.slice(1)));
  const matched = new Set<string>();
  for (const pattern of positive) {
    for (const expanded of expandBraces(pattern)) {
      const re = globToRegExp(expanded);
      for (const dir of packageDirs) if (re.test(dir)) matched.add(dir);
    }
  }
  for (const pattern of negative) {
    const re = globToRegExp(pattern);
    for (const dir of [...matched]) if (re.test(dir)) matched.delete(dir);
  }
  const packages = [...matched].sort();
  return {
    manager,
    patterns,
    packages: packages.slice(0, MAX_WORKSPACE_PACKAGES),
    ...(walked.truncated || packages.length > MAX_WORKSPACE_PACKAGES ? { truncated: true } : {}),
  };
}

/** A single recursive command for workspace test scripts, when no root test script exists. */
export function workspaceTestCommand(repo: string): WorkspaceTestCommand | null {
  const workspaces = discoverWorkspaces(repo);
  if (!workspaces) return null;
  const packages = workspaces.packages.filter((dir) => {
    const pkg = readJson(path.join(repo, dir, "package.json"));
    return typeof pkg?.scripts?.test === "string" && pkg.scripts.test.trim().length > 0;
  });
  if (packages.length === 0) return null;
  // A truncated package list cannot prove "every workspace has a test script";
  // Yarn and Bun need that proof, so fall back to an explicit command.
  if (workspaces.truncated && (workspaces.manager === "yarn" || workspaces.manager === "bun")) return null;
  // npm and pnpm can skip packages without a test script. Yarn and Bun cannot
  // do that reliably, so only offer their recursive command when every
  // discovered workspace has a test script.
  if ((workspaces.manager === "yarn" || workspaces.manager === "bun") && packages.length !== workspaces.packages.length) {
    return null;
  }
  const yarnArgs = (): string[] => {
    const pkg = readJson(path.join(repo, "package.json"));
    const declared = typeof pkg?.packageManager === "string" ? pkg.packageManager : "";
    const major = Number(declared.match(/^yarn@(\d+)/)?.[1] ?? 1);
    const lock = readText(path.join(repo, "yarn.lock"));
    // Yarn Classic uses `workspaces run`; Berry uses `workspaces foreach`.
    return major >= 2 || /^__metadata:/m.test(lock)
      ? ["workspaces", "foreach", "-A", "run", "test"]
      : ["workspaces", "run", "test"];
  };
  const args =
    workspaces.manager === "pnpm"
      ? ["-r", "--if-present", "test"]
      : workspaces.manager === "yarn"
        ? yarnArgs()
        : workspaces.manager === "bun"
          ? ["run", "--filter", "*", "test"]
          : ["test", "--workspaces", "--if-present"];
  const cmd = workspaces.manager;
  return {
    manager: workspaces.manager,
    cmd,
    args,
    packages,
    runner:
      `${cmd} workspaces (${packages.length} package${packages.length === 1 ? "" : "s"} with tests)` +
      (workspaces.truncated ? " — package scan truncated at its bound" : ""),
  };
}

function hasMakeTarget(repo: string, target: string): boolean {
  const text = readText(path.join(repo, "Makefile"));
  if (!text) return false;
  return new RegExp("^" + target.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\s*:", "m").test(text);
}

function hasNamedTarget(repo: string, file: string, target: string): boolean {
  const text = readText(path.join(repo, file));
  if (!text) return false;
  return new RegExp("^\\s*" + target + "\\s*:", "m").test(text);
}

/** Build systems declared by marker files at the repository root. */
export function discoverBuildSystems(repo: string): BuildSystemInfo[] {
  const root = path.resolve(repo);
  const found: BuildSystemInfo[] = [];
  const add = (id: string, label: string, source: string, command?: string) => {
    if (found.some((item) => item.id === id)) return;
    found.push({ id, label, source, ...(command ? { command } : {}) });
  };

  const pkg = readJson(path.join(root, "package.json"));
  if (pkg) {
    const manager = detectPackageManager(root);
    const hasBuild = typeof pkg.scripts?.build === "string" && pkg.scripts.build.trim().length > 0;
    if (hasBuild) add("node", `Node build (${manager})`, "package.json", `${manager} run build`);
    if (!hasBuild) {
      const workspaces = discoverWorkspaces(root);
      const workspaceBuilds = (workspaces?.packages ?? []).filter((dir) => {
        const wsPkg = readJson(path.join(root, dir, "package.json"));
        return typeof wsPkg?.scripts?.build === "string" && wsPkg.scripts.build.trim().length > 0;
      });
      if (workspaceBuilds.length > 0) {
        // There is no single cross-manager recursive build command; report the
        // shape without pretending `${manager} workspaces` is a build.
        add("node-workspaces", `Node workspace builds (${workspaceBuilds.length})`, "package.json");
      }
    }
  }

  if (hasMakeTarget(root, "build")) add("make", "Make build", "Makefile", "make build");
  if (fs.existsSync(path.join(root, "CMakeLists.txt"))) add("cmake", "CMake project (configure required)", "CMakeLists.txt");
  for (const marker of ["BUILD", "BUILD.bazel", "WORKSPACE", "WORKSPACE.bazel", "MODULE.bazel"]) {
    if (fs.existsSync(path.join(root, marker))) add("bazel", "Bazel build", marker, "bazel build //...");
  }
  if (fs.existsSync(path.join(root, "pom.xml"))) add("maven", "Maven build", "pom.xml", "mvn package -DskipTests");
  if (fs.existsSync(path.join(root, "build.gradle")) || fs.existsSync(path.join(root, "build.gradle.kts")) || fs.existsSync(path.join(root, "gradlew")) || fs.existsSync(path.join(root, "gradlew.bat"))) {
    const wrapper = process.platform === "win32" ? "gradlew.bat" : "gradlew";
    const source = fs.existsSync(path.join(root, "build.gradle.kts"))
      ? "build.gradle.kts"
      : fs.existsSync(path.join(root, "build.gradle"))
        ? "build.gradle"
        : wrapper;
    add("gradle", "Gradle build", source, fs.existsSync(path.join(root, wrapper)) ? `${wrapper} assemble` : "gradle assemble");
  }
  if (fs.existsSync(path.join(root, "Cargo.toml"))) add("cargo", "Cargo build", "Cargo.toml", "cargo build");
  if (fs.existsSync(path.join(root, "go.mod"))) add("go", "Go build", "go.mod", "go build ./...");
  if (fs.existsSync(path.join(root, "Package.swift"))) add("swift", "SwiftPM build", "Package.swift", "swift build");
  if (fs.existsSync(path.join(root, "pubspec.yaml"))) add("flutter", "Flutter build", "pubspec.yaml", "flutter build web");
  if (fs.existsSync(path.join(root, "meson.build"))) add("meson", "Meson project (configure required)", "meson.build");
  if (fs.existsSync(path.join(root, "justfile")) || fs.existsSync(path.join(root, "Justfile"))) {
    const file = fs.existsSync(path.join(root, "justfile")) ? "justfile" : "Justfile";
    if (hasNamedTarget(root, file, "build")) add("just", "Just build", file, "just build");
  }
  if (fs.existsSync(path.join(root, "Taskfile.yml")) || fs.existsSync(path.join(root, "Taskfile.yaml"))) {
    const file = fs.existsSync(path.join(root, "Taskfile.yml")) ? "Taskfile.yml" : "Taskfile.yaml";
    if (hasNamedTarget(root, file, "build")) add("task", "Task build", file, "task build");
  }
  if (fs.existsSync(path.join(root, "mix.exs"))) add("mix", "Mix compile", "mix.exs", "mix compile");
  if (fs.existsSync(path.join(root, "flake.nix")) || fs.existsSync(path.join(root, "default.nix"))) {
    add("nix", "Nix build (flake required)", fs.existsSync(path.join(root, "flake.nix")) ? "flake.nix" : "default.nix");
  }
  if (fs.existsSync(path.join(root, "composer.json"))) add("composer", "Composer dependencies", "composer.json");
  if (fs.existsSync(path.join(root, "Gemfile"))) add("bundler", "Bundler dependencies", "Gemfile");
  try {
    const top = fs.readdirSync(root, { withFileTypes: true });
    const dotnet = top.find((entry) => entry.isFile() && entry.name.endsWith(".sln"));
    const csproj = top.find((entry) => entry.isFile() && entry.name.endsWith(".csproj"));
    if (dotnet || csproj) add("dotnet", ".NET build", dotnet?.name ?? csproj?.name ?? "*.csproj", "dotnet build");
  } catch { /* unreadable root */ }
  return found;
}

/**
 * A conservative build command for languages without a dedicated analyzer.
 * Commands that need a configure/install step are deliberately omitted.
 */
export function genericBuildCommand(repo: string): GenericBuildCommand | null {
  const root = path.resolve(repo);
  if (hasMakeTarget(root, "build")) return { cmd: "make", args: ["build"], sizeDir: "build", label: "make build" };
  if (["BUILD", "BUILD.bazel", "WORKSPACE", "WORKSPACE.bazel", "MODULE.bazel"].some((marker) => fs.existsSync(path.join(root, marker)))) {
    return { cmd: "bazel", args: ["build", "//..."], sizeDir: null, label: "bazel build //..." };
  }
  if (fs.existsSync(path.join(root, "Package.swift"))) return { cmd: "swift", args: ["build"], sizeDir: ".build", label: "swift build" };
  for (const file of ["justfile", "Justfile"]) {
    if (hasNamedTarget(root, file, "build")) return { cmd: "just", args: ["build"], sizeDir: null, label: "just build" };
  }
  for (const file of ["Taskfile.yml", "Taskfile.yaml"]) {
    if (hasNamedTarget(root, file, "build")) return { cmd: "task", args: ["build"], sizeDir: null, label: "task build" };
  }
  if (fs.existsSync(path.join(root, "mix.exs"))) return { cmd: "mix", args: ["compile"], sizeDir: "_build", label: "mix compile" };
  return null;
}
