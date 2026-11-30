import { Command } from "commander";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import chalk from "chalk";
import { execa } from "execa";

const DEFAULT_REGISTRY = "https://registry.npmjs.org";
export const UP_TO_DATE = "You're up to date with OpenPitStop!!";

interface Version {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

function parseVersion(raw: string): Version | null {
  const match = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(raw.trim());
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ? match[4].split(".") : [],
  };
}

function comparePrerelease(a: string[], b: string[]): number {
  if (a.length === 0 && b.length === 0) return 0;
  if (a.length === 0) return 1;
  if (b.length === 0) return -1;
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const left = a[index];
    const right = b[index];
    if (left === undefined) return -1;
    if (right === undefined) return 1;
    if (left === right) continue;
    const leftNumber = /^\d+$/.test(left) ? Number(left) : null;
    const rightNumber = /^\d+$/.test(right) ? Number(right) : null;
    if (leftNumber !== null && rightNumber !== null) return leftNumber - rightNumber;
    if (leftNumber !== null) return -1;
    if (rightNumber !== null) return 1;
    return left < right ? -1 : 1;
  }
  return 0;
}

export function compareVersions(a: string, b: string): number {
  const left = parseVersion(a);
  const right = parseVersion(b);
  if (!left || !right) return a < b ? -1 : a > b ? 1 : 0;
  for (const key of ["major", "minor", "patch"] as const) {
    if (left[key] !== right[key]) return left[key] - right[key];
  }
  return comparePrerelease(left.prerelease, right.prerelease);
}

function packageRoot(): string {
  return path.dirname(fileURLToPath(new URL("../../package.json", import.meta.url)));
}

function localVersion(): string {
  const pkg = JSON.parse(fs.readFileSync(path.join(packageRoot(), "package.json"), "utf8")) as { version?: string };
  return pkg.version ?? "0.0.0";
}

/** Never echo registry userinfo or shell-significant characters. */
export function redactRegistry(registry: string): string {
  try {
    const url = new URL(registry);
    if (url.username) url.username = "***";
    if (url.password) url.password = "***";
    for (const key of [...url.searchParams.keys()]) {
      if (/token|auth|key|secret|password/i.test(key)) url.searchParams.set(key, "***");
    }
    return url.href;
  } catch {
    return "<invalid registry URL>";
  }
}

function redactCredentials(text: string): string {
  return text.replace(/https?:\/\/[^\s@/]+@/gi, (match) => match.replace(/^https?:\/\/[^@]+@/i, "https://***@"));
}

function validateRegistry(registry: string): URL {
  let base: URL;
  try {
    base = new URL(registry);
  } catch {
    throw new Error("Invalid registry URL: " + redactRegistry(registry));
  }
  const local = base.hostname === "localhost" || base.hostname === "127.0.0.1" || base.hostname === "[::1]";
  if (base.protocol !== "https:" && !(base.protocol === "http:" && local)) {
    throw new Error("Registry must use HTTPS (plain HTTP is allowed only for localhost): " + redactRegistry(registry));
  }
  // npm receives this value through a Windows shell shim in some environments.
  if (/[\s&|<>^"'`%!]/.test(base.href)) {
    throw new Error("Registry URL contains characters that are unsafe on a command line.");
  }
  return base;
}

interface RegistryResponse { version?: string; error?: string; }

async function latestVersion(registry: string, tag: string): Promise<string> {
  const base = validateRegistry(registry);
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(tag)) throw new Error("Invalid npm dist-tag: " + tag);
  const url = new URL("openpitstop/" + encodeURIComponent(tag), base.href.endsWith("/") ? base.href : base.href + "/");
  const shown = redactRegistry(url.href);
  const response = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error("Registry returned HTTP " + response.status + " for " + shown);
  const body = (await response.json()) as RegistryResponse;
  if (typeof body.version !== "string" || !parseVersion(body.version)) {
    throw new Error("Registry response did not contain a valid version for tag " + tag);
  }
  return body.version;
}

async function npm(args: string[], cwd: string): Promise<{ code: number; stdout: string; stderr: string; error?: string }> {
  const result = await execa(process.platform === "win32" ? "npm.cmd" : "npm", args, {
    cwd,
    reject: false,
    timeout: 180000,
    windowsHide: true,
    shell: process.platform === "win32",
  });
  return {
    code: result.exitCode ?? 1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    ...(result.shortMessage ? { error: result.shortMessage } : {}),
  };
}

export type InstallKind = "global" | "local" | "npx" | "unknown";

export function classifyInstallRoot(root: string, globalRoot = ""): InstallKind {
  const normalized = root.replace(/\\/g, "/");
  if (/\/_npx\//.test(normalized)) return "npx";
  if (normalized.lastIndexOf("/node_modules/") < 0) return "unknown";
  return globalRoot && samePath(globalRoot, root) ? "global" : "local";
}

function localRootFor(root: string): string {
  const normalized = root.replace(/\\/g, "/");
  const nodeModulesAt = normalized.lastIndexOf("/node_modules/");
  return nodeModulesAt < 0 ? process.cwd() : root.slice(0, root.length - (normalized.length - nodeModulesAt));
}

async function detectInstallKind(): Promise<{ kind: InstallKind; cwd: string; root: string }> {
  const root = packageRoot();
  const prefix = await npm(["prefix", "-g"], root);
  const globalRoot = prefix.code === 0 ? path.join(prefix.stdout.trim(), "node_modules", "openpitstop") : "";
  const kind = classifyInstallRoot(root, globalRoot);
  const cwd = kind === "local" ? localRootFor(root) : kind === "unknown" ? process.cwd() : root;
  return { kind, cwd, root };
}

function samePath(left: string, right: string): boolean {
  try {
    const a = fs.realpathSync.native(left);
    const b = fs.realpathSync.native(right);
    return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch {
    const a = path.resolve(left);
    const b = path.resolve(right);
    return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  }
}

async function installedVersion(cwd: string, kind: "global" | "local"): Promise<string | null> {
  const result = await npm(
    kind === "global"
      ? ["ls", "-g", "openpitstop", "--depth=0", "--json"]
      : ["ls", "openpitstop", "--depth=0", "--json"],
    cwd,
  );
  if (result.code !== 0) return null;
  try {
    const body = JSON.parse(result.stdout) as { dependencies?: Record<string, { version?: string }> };
    return body.dependencies?.openpitstop?.version ?? null;
  } catch { return null; }
}

/** Usage errors are 2; registry/network/install failures are 1. */
export function updateErrorExitCode(message: string): 1 | 2 {
  return /^(Invalid registry|Registry must use HTTPS|Registry URL contains|Invalid npm dist-tag)/.test(message) ? 2 : 1;
}

export interface UpdateOptions {
  check?: boolean;
  json?: boolean;
  force?: boolean;
  dryRun?: boolean;
  tag?: string;
  registry?: string;
}

export interface UpdateResult {
  current: string;
  latest: string;
  tag: string;
  upToDate: boolean;
  updated: boolean;
  installed: string | null;
  installKind: InstallKind;
  checked: boolean;
  message: string;
}

export async function runUpdate(options: UpdateOptions = {}): Promise<UpdateResult> {
  const current = localVersion();
  const tag = options.tag?.trim() || "latest";
  const registry = options.registry?.trim() || process.env.PITSTOP_REGISTRY || DEFAULT_REGISTRY;
  const latest = await latestVersion(registry, tag);
  const comparison = compareVersions(latest, current);
  const upToDate = comparison <= 0;
  const install = await detectInstallKind();
  let updated = false;
  let installed: string | null = null;
  let message = upToDate ? UP_TO_DATE : "Update available: " + current + " -> " + latest;
  if (options.check || (upToDate && !options.force)) {
    return { current, latest, tag, upToDate, updated, installed, installKind: install.kind, checked: true, message };
  }
  if (install.kind === "npx") {
    message =
      "This copy is running from the npx cache, which npm does not update in place. " +
      "Run `npx openpitstop@" + tag + "` (or install globally) to use " + latest + ".";
    return { current, latest, tag, upToDate, updated, installed, installKind: install.kind, checked: true, message };
  }
  if (install.kind === "unknown") {
    if (options.dryRun) {
      message =
        "Dry run: install kind is unknown; would run npm install -g openpitstop@" +
        tag +
        " or npm install openpitstop@" +
        tag +
        " in the project.";
      return { current, latest, tag, upToDate, updated, installed, installKind: install.kind, checked: true, message };
    }
    throw new Error(
      "Could not determine whether OpenPitStop is installed globally, locally or through npx. " +
        "Update explicitly with `npm install -g openpitstop@" + tag + "` or `npm install openpitstop@" + tag + "` in your project.",
    );
  }
  const args =
    install.kind === "global"
      ? ["install", "-g", "openpitstop@" + tag, "--registry", registry]
      : ["install", "openpitstop@" + tag, "--registry", registry];
  const shown = "npm install " + (install.kind === "global" ? "-g " : "") + "openpitstop@" + tag + " --registry " + redactRegistry(registry);
  if (options.dryRun) {
    message = "Dry run: would run " + shown;
    return { current, latest, tag, upToDate, updated, installed, installKind: install.kind, checked: true, message };
  }
  const result = await npm(args, install.cwd);
  if (result.code !== 0) {
    const detail = redactCredentials((result.stderr || result.stdout || result.error || "unknown error").trim());
    throw new Error(shown + " failed (" + result.code + "): " + detail);
  }
  installed = await installedVersion(install.cwd, install.kind);
  if (!installed) {
    throw new Error(shown + " finished, but the installed version could not be verified; run `pitstop --version`.");
  }
  if (compareVersions(installed, latest) < 0) {
    throw new Error("npm reported success but the installed version is " + installed + ", expected " + latest + ".");
  }
  updated = true;
  message = "OpenPitStop updated: " + current + " -> " + installed;
  return { current, latest, tag, upToDate, updated, installed, installKind: install.kind, checked: true, message };
}

export function formatUpdateResult(result: UpdateResult): string {
  if (result.message === UP_TO_DATE) return UP_TO_DATE;
  return result.message;
}

async function updateAction(options: UpdateOptions): Promise<void> {
  try {
    const result = await runUpdate(options);
    if (options.json) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    console.log(formatUpdateResult(result));
    if (!result.upToDate && result.updated) {
      console.log(
        chalk.dim(
          "Installed " +
            (result.installed ?? result.latest) +
            (result.installKind === "global" ? " globally." : " in the local project.") +
            " Run `pitstop --version` to confirm.",
        ),
      );
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (options.json) console.log(JSON.stringify({ error: message }, null, 2));
    else console.error(chalk.red("OpenPitStop update failed: " + message));
    process.exitCode = updateErrorExitCode(message);
  }
}

export function updateCli(argv: string[]): Promise<void> {
  const program = new Command();
  program
    .name("pitstop-update")
    .description("Check for and install the latest OpenPitStop package.")
    .option("--check", "only check the registry; do not install")
    .option("--json", "print the update result as JSON")
    .option("--force", "reinstall even when the installed version is current")
    .option("--dry-run", "show what would run without installing")
    .option("--tag <tag>", "npm dist-tag to install", "latest")
    .option("--registry <url>", "npm registry base URL");
  program.action((options: UpdateOptions) => updateAction(options));
  return program.parseAsync(["node", "pitstop-update", ...argv]).then(() => undefined);
}

export const update = new Command("update")
  .description("Check for and install the latest OpenPitStop package.")
  .option("--check", "only check the registry; do not install")
  .option("--json", "print the update result as JSON")
  .option("--force", "reinstall even when the installed version is current")
  .option("--dry-run", "show what would run without installing")
  .option("--tag <tag>", "npm dist-tag to install", "latest")
  .option("--registry <url>", "npm registry base URL")
  .action((options: UpdateOptions) => updateAction(options));

export default update;
