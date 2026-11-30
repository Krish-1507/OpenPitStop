import { Command } from "commander";
import fs from "node:fs";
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

function localVersion(): string {
  const pkg = JSON.parse(fs.readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version?: string };
  return pkg.version ?? "0.0.0";
}

interface RegistryResponse { version?: string; error?: string; }

async function latestVersion(registry: string, tag: string): Promise<string> {
  let base: URL;
  try { base = new URL(registry); } catch { throw new Error("Invalid registry URL: " + registry); }
  if (base.protocol !== "https:" && base.protocol !== "http:") throw new Error("Registry must use http(s): " + registry);
  const url = new URL("openpitstop/" + encodeURIComponent(tag), base.href.endsWith("/") ? base.href : base.href + "/");
  const response = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error("Registry returned HTTP " + response.status + " for " + url.href);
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

async function installedVersion(cwd: string): Promise<string | null> {
  const result = await npm(["ls", "-g", "openpitstop", "--depth=0", "--json"], cwd);
  if (result.code !== 0) return null;
  try {
    const body = JSON.parse(result.stdout) as { dependencies?: Record<string, { version?: string }> };
    return body.dependencies?.openpitstop?.version ?? null;
  } catch { return null; }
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
  const cwd = process.cwd();
  let updated = false;
  let installed: string | null = null;
  let message = upToDate ? UP_TO_DATE : "Update available: " + current + " -> " + latest;
  if (options.check || (upToDate && !options.force)) {
    return { current, latest, tag, upToDate, updated, installed, checked: true, message };
  }
  if (options.dryRun) {
    message = "Dry run: would run npm install -g openpitstop@" + tag + " --registry " + registry;
    return { current, latest, tag, upToDate, updated, installed, checked: true, message };
  }
  const result = await npm(["install", "-g", "openpitstop@" + tag, "--registry", registry], cwd);
  if (result.code !== 0) {
    const detail = (result.stderr || result.stdout || result.error || "unknown error").trim();
    throw new Error("npm install -g openpitstop@" + tag + " failed (" + result.code + "): " + detail);
  }
  installed = await installedVersion(cwd);
  if (!installed) {
    throw new Error("npm install -g openpitstop@" + tag + " finished, but the installed version could not be verified; run `pitstop --version`.");
  }
  if (compareVersions(installed, latest) < 0) {
    throw new Error("npm reported success but the installed version is " + installed + ", expected " + latest + ".");
  }
  updated = true;
  message = "OpenPitStop updated: " + current + " -> " + installed;
  return { current, latest, tag, upToDate, updated, installed, checked: true, message };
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
      console.log(chalk.dim("Installed " + (result.installed ?? result.latest) + " globally. Run `pitstop --version` to confirm."));
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (options.json) console.log(JSON.stringify({ error: message }, null, 2));
    else console.error(chalk.red("OpenPitStop update failed: " + message));
    process.exitCode = 1;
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
