import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { analyzeSecurityStatic } from "../analyzers/securityStatic.js";
import { analyzeInterproceduralTaint } from "../analyzers/interproceduralTaint.js";
import { analyzeTypeAwareTaint } from "../analyzers/typeAwareTaint.js";
import { analyzeStatic } from "../pen/static.js";
import { walkFiles } from "../analyzers/util.js";
import type { ScanIssue } from "../analyzers/types.js";

const CODE_EXTS = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];

export interface ScaleTreeStats {
  files: number;
  lines: number;
  bytes: number;
}

export interface ScaleRunResult {
  root: string;
  tree: ScaleTreeStats;
  staticMs: number;
  taintMs: number;
  typeAwareMs: number;
  penStaticMs: number;
  totalMs: number;
  staticIssues: number;
  taintIssues: number;
  typeAwareIssues: number;
  typeAwareNote?: string;
  penFindings: number;
  fingerprint: string;
}

export interface ScaleRunOptions {
  includeTypeAware?: boolean;
}

export function measureScaleTree(root: string): ScaleTreeStats {
  const stats: ScaleTreeStats = { files: 0, lines: 0, bytes: 0 };
  for (const file of [...walkFiles(root, CODE_EXTS)].sort()) {
    let text = "";
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    stats.files++;
    stats.bytes += Buffer.byteLength(text);
    stats.lines += text.length === 0 ? 0 : text.split(/\r?\n/).length;
  }
  return stats;
}

function issueKey(issue: ScanIssue): string {
  return [issue.type, issue.file ?? "", issue.line ?? 0, issue.description].join("|");
}

export function fingerprintIssues(issues: ScanIssue[]): string {
  return [...issues.map(issueKey)].sort().join("\n");
}

export async function runScaleBench(root: string, options: ScaleRunOptions = {}): Promise<ScaleRunResult> {
  const resolved = path.resolve(root);
  const tree = measureScaleTree(resolved);
  const t0 = performance.now();

  const s0 = performance.now();
  const staticIssues = analyzeSecurityStatic(resolved);
  const staticMs = performance.now() - s0;

  const t1 = performance.now();
  const taintIssues = analyzeInterproceduralTaint(resolved);
  const taintMs = performance.now() - t1;

  let typeAwareIssues: ScanIssue[] = [];
  let typeAwareNote: string | undefined;
  const ty0 = performance.now();
  if (options.includeTypeAware !== false) {
    const typed = await analyzeTypeAwareTaint(resolved);
    typeAwareIssues = typed.issues;
    typeAwareNote = typed.note;
  }
  const typeAwareMs = performance.now() - ty0;

  const p0 = performance.now();
  const pen = analyzeStatic(resolved);
  const penStaticMs = performance.now() - p0;

  const totalMs = performance.now() - t0;
  const all = [...staticIssues, ...taintIssues, ...typeAwareIssues];

  return {
    root: resolved,
    tree,
    staticMs,
    taintMs,
    typeAwareMs,
    penStaticMs,
    totalMs,
    staticIssues: staticIssues.length,
    taintIssues: taintIssues.length,
    typeAwareIssues: typeAwareIssues.length,
    ...(typeAwareNote ? { typeAwareNote } : {}),
    penFindings: pen.findings.length,
    fingerprint: fingerprintIssues(all),
  };
}

export interface ScaleComparison {
  ok: boolean;
  differences: string[];
}

/** Determinism comparison: counts, scope and exact issue fingerprints must match. */
export function compareScaleRuns(a: ScaleRunResult, b: ScaleRunResult): ScaleComparison {
  const differences: string[] = [];
  for (const key of ["files", "lines", "bytes"] as const) {
    if (a.tree[key] !== b.tree[key]) {
      differences.push(`tree.${key}: ${a.tree[key]} != ${b.tree[key]}`);
    }
  }
  for (const key of ["staticIssues", "taintIssues", "typeAwareIssues", "penFindings"] as const) {
    if (a[key] !== b[key]) differences.push(`${key}: ${a[key]} != ${b[key]}`);
  }
  if (a.fingerprint !== b.fingerprint) differences.push("issue fingerprint differs");
  return { ok: differences.length === 0, differences };
}

export function formatScaleResult(run: ScaleRunResult): string {
  const fmt = (n: number) => `${n.toFixed(1)}ms`;
  return [
    `root: ${run.root}`,
    `scope: ${run.tree.files} files, ${run.tree.lines} lines, ${run.tree.bytes} bytes`,
    `static: ${run.staticIssues} issues in ${fmt(run.staticMs)}`,
    `taint: ${run.taintIssues} issues in ${fmt(run.taintMs)}`,
    `type-aware: ${run.typeAwareIssues} issues in ${fmt(run.typeAwareMs)}${run.typeAwareNote ? ` (${run.typeAwareNote})` : ""}`,
    `pen static: ${run.penFindings} findings in ${fmt(run.penStaticMs)}`,
    `total: ${fmt(run.totalMs)}`,
    `fingerprint: ${run.fingerprint ? run.fingerprint.split("\n").length + " issue(s)" : "empty"}`,
  ].join("\n");
}
