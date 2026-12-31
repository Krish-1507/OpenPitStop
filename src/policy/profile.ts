import fs from "node:fs";
import path from "node:path";
import type { ScanGateFailOn } from "../analyzers/types.js";

export interface ProfileGatePolicy {
  /** Minimum verification score for `pitstop gate` (0-100). */
  score?: number;
  /** Treat insufficient evidence as a gate failure. */
  strict?: boolean;
  /** Verification layers that must have passing evidence. */
  require?: string[];
  /** Demand a verifiable Ed25519 signature on the baseline seal. */
  requireSignature?: boolean;
}

export interface ProfileScanPolicy {
  /** Severity threshold for `pitstop scan`, or "new" for baseline-only findings. */
  failOn?: ScanGateFailOn;
  /** Minimum structural audit score for `pitstop scan` (0-100). */
  minScore?: number;
}

export interface PolicyProfile {
  schemaVersion: 1;
  gate?: ProfileGatePolicy;
  scan?: ProfileScanPolicy;
}

export interface LoadedPolicyProfile {
  path: string;
  /** Path relative to the repo when inside it, otherwise absolute. */
  displayPath: string;
  explicit: boolean;
  profile: PolicyProfile | null;
}

const SEVERITIES: ScanGateFailOn[] = ["critical", "high", "medium", "low", "new"];

function invalid(file: string, message: string): never {
  throw new Error(`invalid policy profile ${file}: ${message}`);
}

function expectObject(value: unknown, file: string, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid(file, `${label} must be an object`);
  return value as Record<string, unknown>;
}

function rejectUnknownKeys(value: Record<string, unknown>, allowed: string[], file: string, label: string): void {
  const unknown = Object.keys(value).filter((key) => !allowed.includes(key));
  if (unknown.length > 0) invalid(file, `${label} has unknown key(s): ${unknown.join(", ")}`);
}

function readScore(value: unknown, file: string, label: string): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 100) {
    invalid(file, `${label} must be a number from 0 to 100`);
  }
  return value;
}

function readBoolean(value: unknown, file: string, label: string): boolean | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "boolean") invalid(file, `${label} must be true or false`);
  return value;
}

function readStringArray(value: unknown, file: string, label: string): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== "string" || !entry.trim())) {
    invalid(file, `${label} must be an array of non-empty strings`);
  }
  return [...new Set((value as string[]).map((entry) => entry.trim()))];
}

function parseProfile(file: string, raw: unknown): PolicyProfile {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) invalid(file, "root must be a JSON object");
  const root = raw as Record<string, unknown>;
  rejectUnknownKeys(root, ["$schema", "schemaVersion", "gate", "scan"], file, "root");
  if (root.$schema !== undefined && typeof root.$schema !== "string") {
    invalid(file, "$schema must be a string");
  }
  if (root.schemaVersion !== 1) invalid(file, "schemaVersion must be 1");

  const profile: PolicyProfile = { schemaVersion: 1 };
  if (root.gate !== undefined) {
    const gate = expectObject(root.gate, file, "gate");
    rejectUnknownKeys(gate, ["score", "strict", "require", "requireSignature"], file, "gate");
    const score = readScore(gate.score, file, "gate.score");
    const strict = readBoolean(gate.strict, file, "gate.strict");
    const require = readStringArray(gate.require, file, "gate.require");
    const requireSignature = readBoolean(gate.requireSignature, file, "gate.requireSignature");
    profile.gate = {
      ...(score !== undefined ? { score } : {}),
      ...(strict !== undefined ? { strict } : {}),
      ...(require !== undefined ? { require } : {}),
      ...(requireSignature !== undefined ? { requireSignature } : {}),
    };
  }
  if (root.scan !== undefined) {
    const scan = expectObject(root.scan, file, "scan");
    rejectUnknownKeys(scan, ["failOn", "minScore"], file, "scan");
    let failOn: ScanGateFailOn | undefined;
    if (scan.failOn !== undefined) {
      if (typeof scan.failOn !== "string" || !SEVERITIES.includes(scan.failOn as ScanGateFailOn)) {
        invalid(file, `scan.failOn must be one of ${SEVERITIES.join(", ")}`);
      }
      failOn = scan.failOn as ScanGateFailOn;
    }
    const minScore = readScore(scan.minScore, file, "scan.minScore");
    profile.scan = {
      ...(failOn !== undefined ? { failOn } : {}),
      ...(minScore !== undefined ? { minScore } : {}),
    };
  }
  return profile;
}

export function profilePath(repo: string, option?: string | boolean): string {
  if (typeof option === "string") {
    return path.isAbsolute(option) ? option : path.resolve(repo, option);
  }
  return path.join(path.resolve(repo), ".pitstop", "profile.json");
}

/**
 * Load `.pitstop/profile.json` when present. `--profile` without a value forces
 * the default path; `--profile <path>` overrides it and must exist.
 */
export function loadPolicyProfile(repo: string, option?: string | boolean): LoadedPolicyProfile {
  const file = profilePath(repo, option);
  const explicit = option !== undefined;
  const displayPath = (() => {
    const relative = path.relative(path.resolve(repo), file);
    return relative && !relative.startsWith("..") && !path.isAbsolute(relative)
      ? relative.replace(/\\/g, "/")
      : file;
  })();
  if (!fs.existsSync(file)) {
    if (explicit) throw new Error(`policy profile not found: ${file}`);
    return { path: file, displayPath, explicit, profile: null };
  }
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(file, "utf8").replace(/^\uFEFF/, ""));
  } catch (error) {
    invalid(file, `could not parse JSON (${(error as Error).message})`);
  }
  return { path: file, displayPath, explicit, profile: parseProfile(file, raw) };
}
