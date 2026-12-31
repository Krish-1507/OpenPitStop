import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { analyzeSecurityStatic } from "../analyzers/securityStatic.js";
import { analyzeInterproceduralTaint } from "../analyzers/interproceduralTaint.js";
import type { ScanIssue } from "../analyzers/types.js";
import { safeExecAsync } from "../analyzers/util.js";

/**
 * external.ts - a pinned external repository benchmark with human-adjudicated
 * labels. This is deliberately separate from the self-authored bench fixtures:
 * the code comes from outside OpenPitStop, the labels were written by reading
 * those repositories, and the analyzer is not tuned to them.
 *
 * A label names a weakness class, the exact repo file, a line window and the
 * analyzer categories that legitimately represent it. A finding matches only
 * inside that window, so a generic rule in the same file cannot be counted as a
 * hit. Every scoped finding that matches no label is a false positive.
 *
 * The corpus is intentionally small. Precision and recall describe these pinned
 * commits, not the world; the report says so instead of presenting a sample as a
 * population estimate.
 */

export interface ExternalLabel {
  class: string;
  file: string;
  lines?: number[];
  categories: string[];
  evidence: string;
}

export interface ExternalRepoSpec {
  id: string;
  title: string;
  url: string;
  commit?: string;
  license: string;
  scope: string[];
  labels: ExternalLabel[];
  localPath?: string;
  note?: string;
}

export interface ExternalCorpus {
  schemaVersion: 1;
  corpus: string;
  measuredAt: string;
  method: string;
  repos: ExternalRepoSpec[];
}

export interface ExternalFinding {
  category: string;
  file: string;
  line?: number;
  severity?: string;
  title: string;
}

export interface ExternalLabelResult {
  class: string;
  file: string;
  lines?: number[];
  matched: boolean;
  matchedBy?: { category: string; line?: number };
}

export interface ExternalScopeStats {
  files: number;
  lines: number;
  bytes: number;
}

export interface ExternalCategoryStats {
  category: string;
  findings: number;
  truePositives: number;
  falsePositives: number;
  labels: number;
  detectedLabels: number;
  missedLabels: number;
  precision: number | null;
  recall: number | null;
}

export interface ExternalRepoResult {
  id: string;
  title: string;
  url: string;
  license: string;
  status: "ok" | "skipped" | "error";
  commit?: string;
  expectedCommit?: string;
  note?: string;
  labels: ExternalLabelResult[];
  findings: ExternalFinding[];
  falsePositiveFindings: ExternalFinding[];
  outsideScope: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number | null;
  recall: number | null;
  scopeFiles: number;
  scopeLines: number;
  scopeBytes: number;
  falsePositivesPerKLOC: number | null;
  byCategory: ExternalCategoryStats[];
  verdict: "all-detected" | "partial" | "missed" | "clean" | "noisy" | "error" | "skipped";
  durationMs: number;
}

export interface ExternalBenchReport {
  schemaVersion: 1;
  corpus: string;
  generatedAt: string;
  root: string;
  cache: string;
  measuredAt: string;
  method: string;
  /** Engine set behind the numbers: pattern rules alone, or patterns plus dataflow. */
  engines: string[];
  repos: ExternalRepoResult[];
  summary: {
    repos: number;
    labeledRepos: number;
    labels: number;
    truePositives: number;
    falsePositives: number;
    falseNegatives: number;
    precision: number | null;
    recall: number | null;
    scopeFiles: number;
    scopeLines: number;
    scopeBytes: number;
    falsePositivesPerKLOC: number | null;
    byCategory: ExternalCategoryStats[];
  };
  limits: string[];
}

export interface ExternalBenchOptions {
  offline?: boolean;
  cacheDir?: string;
  filter?: string;
  /**
   * Set to false to measure the pattern rules alone. The report always records
   * which engine set produced the numbers, so a regression in the dataflow pass
   * cannot hide behind a combined score.
   */
  interproceduralTaint?: boolean;
}

/** Both engines behind one name: pattern rules plus bounded dataflow. */
export function analyzeSecurityPipeline(dir: string): ScanIssue[] {
  return [...analyzeSecurityStatic(dir), ...analyzeInterproceduralTaint(dir)];
}

const LIMITS = [
  "Precision and recall describe this pinned corpus, not a random sample of the world. Three small repositories are not a population estimate.",
  "Labels are human-adjudicated against the pinned commit and are not derived from the scanner output.",
  "A label matches only a finding category inside its line window. Findings outside the window or outside the scope are never counted as detected.",
  "False positives per 1k scope lines is an intensity measure, not a defect rate; a category with no labels has null recall and is not evidence of a miss.",
  "Static findings are indicated leads, not exploit proof. The external benchmark does not run the applications.",
  "New vulnerabilities in a repository do not appear here until an adjudicator adds a label and pins a new commit.",
];

function fail(file: string, message: string): never {
  throw new Error(file + ": " + message);
}

function readJson(file: string): unknown {
  let text: string;
  try {
    text = fs.readFileSync(file, "utf8").replace(/^\uFEFF/, "");
  } catch (error) {
    fail(file, "unreadable file: " + (error as Error).message);
  }
  try {
    return JSON.parse(text);
  } catch (error) {
    fail(file, "invalid JSON: " + (error as Error).message);
  }
}

function asString(value: unknown, file: string, key: string): string {
  if (typeof value !== "string" || !value.trim()) fail(file, '"' + key + '" must be a non-empty string');
  return value.trim();
}

function asStringArray(value: unknown, file: string, key: string): string[] {
  if (!Array.isArray(value) || value.length === 0) fail(file, '"' + key + '" must be a non-empty array');
  return value.map((entry) => asString(entry, file, key));
}

function normalizePath(value: string): string {
  return value.replace(/\\/g, "/").replace(/^\.\//, "");
}

/** Key used to collapse identical findings from different engines. */
function findingKey(finding: { category: string; file: string; line?: number }): string {
  return finding.category + "|" + normalizePath(finding.file) + "|" + String(finding.line ?? "");
}

export function loadExternalCorpus(dir: string): ExternalCorpus {
  const file = path.join(dir, "corpus.json");
  if (!fs.existsSync(file)) fail(file, "missing corpus.json");
  const raw: any = readJson(file);
  if (raw?.schemaVersion !== 1) fail(file, '"schemaVersion" must be 1');
  const corpus = asString(raw.corpus, file, "corpus");
  const measuredAt = asString(raw.measuredAt, file, "measuredAt");
  const method = asString(raw.method, file, "method");
  if (!Array.isArray(raw.repos) || raw.repos.length === 0) fail(file, '"repos" must be a non-empty array');
  const ids = new Set<string>();
  const repos: ExternalRepoSpec[] = raw.repos.map((entry: any, index: number) => {
    const where = "repos[" + index + "]";
    const id = asString(entry?.id, file, where + ".id");
    if (ids.has(id)) fail(file, 'duplicate repo id "' + id + '"');
    ids.add(id);
    const commit = entry?.commit === undefined ? undefined : asString(entry.commit, file, where + ".commit");
    if (commit && !/^[0-9a-f]{7,40}$/i.test(commit)) fail(file, where + ".commit must be a 7-40 hex git SHA");
    const labelsRaw = entry?.labels;
    if (!Array.isArray(labelsRaw)) fail(file, where + ".labels must be an array");
    const labels: ExternalLabel[] = labelsRaw.map((label: any, labelIndex: number) => {
      const at = where + ".labels[" + labelIndex + "]";
      const lines = label?.lines === undefined ? undefined : Array.isArray(label.lines) ? label.lines : null;
      if (
        label?.lines !== undefined &&
        (!lines || lines.length === 0 || lines.some((n: unknown) => !Number.isInteger(n) || (n as number) < 1))
      ) {
        fail(file, at + ".lines must be a non-empty array of positive integers");
      }
      return {
        class: asString(label?.class, file, at + ".class"),
        file: normalizePath(asString(label?.file, file, at + ".file")),
        ...(lines ? { lines: lines as number[] } : {}),
        categories: asStringArray(label?.categories, file, at + ".categories"),
        evidence: asString(label?.evidence, file, at + ".evidence"),
      };
    });
    const localPath =
      entry?.localPath === undefined
        ? undefined
        : path.resolve(path.dirname(path.dirname(file)), asString(entry.localPath, file, where + ".localPath"));
    return {
      id,
      title: asString(entry?.title, file, where + ".title"),
      url: asString(entry?.url, file, where + ".url"),
      ...(commit ? { commit } : {}),
      license: asString(entry?.license, file, where + ".license"),
      scope: asStringArray(entry?.scope, file, where + ".scope").map(normalizePath),
      labels,
      ...(localPath ? { localPath } : {}),
      ...(entry?.note === undefined ? {} : { note: asString(entry.note, file, where + ".note") }),
    };
  });
  return { schemaVersion: 1, corpus, measuredAt, method, repos };
}

function sanitize(id: string): string {
  return (
    id
      .replace(/[^a-zA-Z0-9._-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 80) || "repo"
  );
}

function firstLine(text: string): string {
  return (
    (text || "")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)[0] ?? ""
  );
}

async function localCheckout(
  spec: ExternalRepoSpec,
  localPath: string,
): Promise<{ dir: string; commit: string; note?: string }> {
  if (!fs.existsSync(localPath) || !fs.statSync(localPath).isDirectory()) {
    throw new Error("localPath does not exist: " + localPath);
  }
  const rev = await safeExecAsync("git", ["rev-parse", "HEAD"], localPath, 30000);
  const sha = rev.code === 0 ? rev.stdout.trim() : null;
  if (spec.commit && sha !== spec.commit) {
    throw new Error("localPath is " + (sha ?? "not a git checkout") + ", expected pinned commit " + spec.commit);
  }
  return { dir: localPath, commit: sha ?? "local", note: "localPath override" };
}

async function gitHead(dir: string): Promise<string | null> {
  try {
    const r = await safeExecAsync("git", ["rev-parse", "HEAD"], dir, 30000);
    return r.code === 0 ? r.stdout.trim() : null;
  } catch {
    return null;
  }
}

function commitMatches(sha: string | null, expected: string | undefined): boolean {
  return !!sha && (!expected || sha === expected || sha.startsWith(expected));
}

function cacheMismatchError(dir: string, sha: string | null, expected: string | undefined): Error {
  return new Error(
    "offline cache miss: " + dir + " is " + (sha ?? "not a git checkout") + ", expected " + (expected ?? "HEAD"),
  );
}

function checkoutMismatchError(head: string | null, expected: string | undefined): Error {
  return new Error("checkout is " + (head ?? "unknown") + ", expected " + (expected ?? "HEAD"));
}

async function cloneExternalRepo(spec: ExternalRepoSpec, cacheRoot: string, dir: string): Promise<void> {
  fs.mkdirSync(cacheRoot, { recursive: true });
  const clone = await safeExecAsync("git", ["clone", "--depth", "1", spec.url, dir], cacheRoot, 300000);
  if (clone.code !== 0) throw new Error("git clone failed: " + firstLine(clone.stderr || clone.stdout));
}

async function fetchPinnedCommit(commit: string, dir: string): Promise<void> {
  const fetched = await safeExecAsync("git", ["fetch", "--depth", "1", "origin", commit], dir, 300000);
  if (fetched.code !== 0) {
    throw new Error("pinned commit " + commit + " is not fetchable: " + firstLine(fetched.stderr || fetched.stdout));
  }
  const checkedOut = await safeExecAsync("git", ["checkout", "--detach", commit], dir, 120000);
  if (checkedOut.code !== 0) {
    throw new Error("could not check out " + commit + ": " + firstLine(checkedOut.stderr || checkedOut.stdout));
  }
}

async function ensureCheckout(
  spec: ExternalRepoSpec,
  cacheRoot: string,
  offline: boolean,
): Promise<{ dir: string; commit: string; note?: string }> {
  if (spec.localPath) return localCheckout(spec, spec.localPath);
  const key = sanitize(spec.id) + "-" + (spec.commit ?? "head").slice(0, 12);
  const dir = path.join(cacheRoot, key);
  if (fs.existsSync(dir)) {
    const sha = await gitHead(dir);
    if (commitMatches(sha, spec.commit)) return { dir, commit: sha as string, note: "cache hit" };
    if (offline) throw cacheMismatchError(dir, sha, spec.commit);
  } else if (offline) {
    throw new Error("offline cache miss: " + dir + " does not exist");
  }
  if (!fs.existsSync(dir)) await cloneExternalRepo(spec, cacheRoot, dir);
  let head = await gitHead(dir);
  if (spec.commit && !commitMatches(head, spec.commit)) {
    await fetchPinnedCommit(spec.commit, dir);
    head = await gitHead(dir);
  }
  if (!commitMatches(head, spec.commit)) throw checkoutMismatchError(head, spec.commit);
  return { dir, commit: head as string };
}

function normalizeFinding(repo: string, issue: ScanIssue): ExternalFinding | null {
  if (!issue.file) return null;
  return {
    category: issue.category ?? issue.type,
    file: normalizePath(path.relative(repo, path.resolve(repo, issue.file))),
    ...(issue.line ? { line: issue.line } : {}),
    ...(issue.severity ? { severity: issue.severity } : {}),
    title: (issue.title ?? issue.description ?? "").replace(/^\[indicated\]\s*/, "").slice(0, 160),
  };
}

function labelMatches(finding: ExternalFinding, label: ExternalLabel): boolean {
  if (finding.file !== label.file) return false;
  if (!label.categories.includes(finding.category)) return false;
  if (label.lines && !(finding.line !== undefined && label.lines.includes(finding.line))) return false;
  return true;
}

const SCOPE_SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  ".cache",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
]);

/** Measure the declared scope so false positives can be compared per 1k LOC. */
export function measureExternalScope(repo: string, scope: string[]): ExternalScopeStats {
  const stats: ExternalScopeStats = { files: 0, lines: 0, bytes: 0 };
  const seen = new Set<string>();
  const addFile = (file: string): void => {
    const abs = path.resolve(file);
    if (seen.has(abs)) return;
    seen.add(abs);
    try {
      const st = fs.lstatSync(abs);
      if (!st.isFile() || st.isSymbolicLink() || st.size > 4 * 1024 * 1024) return;
      const buffer = fs.readFileSync(abs);
      if (buffer.includes(0)) return;
      const text = buffer.toString("utf8");
      const lines = text.length === 0 ? 0 : text.split(/\r\n|\r|\n/).length - (/(?:\r\n|\r|\n)$/.test(text) ? 1 : 0);
      stats.files++;
      stats.lines += lines;
      stats.bytes += st.size;
    } catch {
      /* unreadable scope entries contribute no measurable lines */
    }
  };
  const addPath = (entry: string): void => {
    const abs = path.resolve(repo, entry);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(abs);
    } catch {
      return;
    }
    if (st.isFile()) {
      addFile(abs);
      return;
    }
    if (!st.isDirectory() || st.isSymbolicLink()) return;
    for (const child of fs.readdirSync(abs, { withFileTypes: true })) {
      if (child.isSymbolicLink()) continue;
      if (child.isDirectory()) {
        if (!SCOPE_SKIP_DIRS.has(child.name)) addPath(path.relative(repo, path.join(abs, child.name)));
      } else if (child.isFile()) addFile(path.join(abs, child.name));
    }
  };
  for (const entry of scope) addPath(normalizePath(entry));
  return stats;
}

function buildCategoryStats(
  spec: ExternalRepoSpec,
  labels: ExternalLabelResult[],
  scoped: ExternalFinding[],
): ExternalCategoryStats[] {
  const categories = new Set<string>();
  for (const finding of scoped) categories.add(finding.category);
  for (const label of spec.labels) for (const category of label.categories) categories.add(category);
  return [...categories]
    .sort()
    .map((category) => {
      const findings = scoped.filter((finding) => finding.category === category);
      const truePositives = findings.filter((finding) =>
        spec.labels.some((label) => labelMatches(finding, label)),
      ).length;
      const falsePositives = findings.length - truePositives;
      const categoryLabels = spec.labels
        .map((label, index) => ({ label, matched: labels[index]?.matched === true }))
        .filter((entry) => entry.label.categories.includes(category));
      const detectedLabels = categoryLabels.filter((entry) => entry.matched).length;
      const missedLabels = categoryLabels.length - detectedLabels;
      return {
        category,
        findings: findings.length,
        truePositives,
        falsePositives,
        labels: categoryLabels.length,
        detectedLabels,
        missedLabels,
        precision: truePositives + falsePositives === 0 ? null : truePositives / (truePositives + falsePositives),
        recall: categoryLabels.length === 0 ? null : detectedLabels / categoryLabels.length,
      };
    });
}

function aggregateCategories(rows: ExternalCategoryStats[]): ExternalCategoryStats[] {
  const merged = new Map<string, ExternalCategoryStats>();
  for (const row of rows) {
    const current = merged.get(row.category) ?? {
      category: row.category,
      findings: 0,
      truePositives: 0,
      falsePositives: 0,
      labels: 0,
      detectedLabels: 0,
      missedLabels: 0,
      precision: null,
      recall: null,
    };
    current.findings += row.findings;
    current.truePositives += row.truePositives;
    current.falsePositives += row.falsePositives;
    current.labels += row.labels;
    current.detectedLabels += row.detectedLabels;
    current.missedLabels += row.missedLabels;
    merged.set(row.category, current);
  }
  return [...merged.values()]
    .map((row) => ({
      ...row,
      precision:
        row.truePositives + row.falsePositives === 0
          ? null
          : row.truePositives / (row.truePositives + row.falsePositives),
      recall: row.labels === 0 ? null : row.detectedLabels / row.labels,
    }))
    .sort((a, b) => b.findings - a.findings || a.category.localeCompare(b.category));
}

function perKLOC(falsePositives: number, lines: number): number | null {
  if (lines <= 0) return null;
  return Math.round((falsePositives / (lines / 1000)) * 100) / 100;
}

export function assessExternalRepo(
  spec: ExternalRepoSpec,
  findings: ExternalFinding[],
  commit: string,
  durationMs: number,
  note?: string,
  scopeStats: ExternalScopeStats = { files: 0, lines: 0, bytes: 0 },
): ExternalRepoResult {
  const scope = new Set(spec.scope.map(normalizePath));
  const scoped = findings.filter((finding) => scope.has(finding.file));
  const labels: ExternalLabelResult[] = spec.labels.map((label) => {
    const hit = scoped.find((finding) => labelMatches(finding, label));
    return {
      class: label.class,
      file: label.file,
      ...(label.lines ? { lines: label.lines } : {}),
      matched: !!hit,
      ...(hit ? { matchedBy: { category: hit.category, ...(hit.line ? { line: hit.line } : {}) } } : {}),
    };
  });
  const falsePositiveFindings = scoped.filter((finding) => !spec.labels.some((label) => labelMatches(finding, label)));
  const truePositives = labels.filter((label) => label.matched).length;
  const falseNegatives = labels.length - truePositives;
  const falsePositives = falsePositiveFindings.length;
  const precision = truePositives + falsePositives === 0 ? null : truePositives / (truePositives + falsePositives);
  const recall = labels.length === 0 ? null : truePositives / labels.length;
  const verdict: ExternalRepoResult["verdict"] =
    labels.length === 0
      ? falsePositives > 0
        ? "noisy"
        : "clean"
      : truePositives === labels.length && falsePositives === 0
        ? "all-detected"
        : truePositives === 0
          ? "missed"
          : "partial";
  return {
    id: spec.id,
    title: spec.title,
    url: spec.url,
    license: spec.license,
    status: "ok",
    commit,
    ...(spec.commit ? { expectedCommit: spec.commit } : {}),
    ...(note ? { note } : {}),
    labels,
    findings: scoped,
    falsePositiveFindings,
    outsideScope: findings.length - scoped.length,
    truePositives,
    falsePositives,
    falseNegatives,
    precision,
    recall,
    scopeFiles: scopeStats.files,
    scopeLines: scopeStats.lines,
    scopeBytes: scopeStats.bytes,
    falsePositivesPerKLOC: perKLOC(falsePositives, scopeStats.lines),
    byCategory: buildCategoryStats(spec, labels, scoped),
    verdict,
    durationMs,
  };
}

function aggregate(rows: ExternalRepoResult[]): ExternalBenchReport["summary"] {
  const truePositives = rows.reduce((n, row) => n + row.truePositives, 0);
  const falsePositives = rows.reduce((n, row) => n + row.falsePositives, 0);
  const falseNegatives = rows.reduce((n, row) => n + row.falseNegatives, 0);
  const scopeFiles = rows.reduce((n, row) => n + row.scopeFiles, 0);
  const scopeLines = rows.reduce((n, row) => n + row.scopeLines, 0);
  const scopeBytes = rows.reduce((n, row) => n + row.scopeBytes, 0);
  return {
    repos: 0,
    labeledRepos: 0,
    labels: 0,
    truePositives,
    falsePositives,
    falseNegatives,
    precision: truePositives + falsePositives === 0 ? null : truePositives / (truePositives + falsePositives),
    recall: truePositives + falseNegatives === 0 ? null : truePositives / (truePositives + falseNegatives),
    scopeFiles,
    scopeLines,
    scopeBytes,
    falsePositivesPerKLOC: perKLOC(falsePositives, scopeLines),
    byCategory: aggregateCategories(rows.flatMap((row) => row.byCategory)),
  };
}

function errorRepoResult(
  spec: ExternalRepoSpec,
  status: "skipped" | "error",
  note: string,
  durationMs: number,
  commit?: string,
): ExternalRepoResult {
  return {
    id: spec.id,
    title: spec.title,
    url: spec.url,
    license: spec.license,
    status,
    ...(commit ? { commit } : {}),
    ...(spec.commit ? { expectedCommit: spec.commit } : {}),
    note,
    labels: [],
    findings: [],
    falsePositiveFindings: [],
    outsideScope: 0,
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0,
    precision: null,
    recall: null,
    scopeFiles: 0,
    scopeLines: 0,
    scopeBytes: 0,
    falsePositivesPerKLOC: null,
    byCategory: [],
    verdict: status,
    durationMs,
  };
}

function normalizeScanFindings(dir: string, scan: (dir: string) => ScanIssue[]): ExternalFinding[] {
  const seen = new Set<string>();
  return scan(dir)
    .map((issue) => normalizeFinding(dir, issue))
    .filter((finding): finding is ExternalFinding => finding !== null)
    .filter((finding) => {
      const key = findingKey(finding);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
}

async function runOneExternalRepo(
  spec: ExternalRepoSpec,
  cache: string,
  offline: boolean | undefined,
  interproceduralTaint: boolean | undefined,
): Promise<ExternalRepoResult> {
  const start = performance.now();
  const fetched = await ensureCheckout(spec, cache, offline === true).then(
    (value) => ({ value, error: undefined as Error | undefined }),
    (error: Error) => ({ value: undefined, error }),
  );
  if (fetched.error || !fetched.value) {
    const status = offline ? "skipped" : "error";
    return errorRepoResult(spec, status, (fetched.error as Error).message, Math.round(performance.now() - start));
  }
  const checkout = fetched.value;
  try {
    const scan = interproceduralTaint === false ? analyzeSecurityStatic : analyzeSecurityPipeline;
    const scopeStats = measureExternalScope(checkout.dir, spec.scope);
    return assessExternalRepo(
      spec,
      normalizeScanFindings(checkout.dir, scan),
      checkout.commit,
      Math.round(performance.now() - start),
      checkout.note,
      scopeStats,
    );
  } catch (error) {
    return errorRepoResult(spec, "error", (error as Error).message, Math.round(performance.now() - start), checkout.commit);
  }
}

export async function runExternalBench(dir: string, options: ExternalBenchOptions = {}): Promise<ExternalBenchReport> {
  const root = path.resolve(dir);
  const corpus = loadExternalCorpus(root);
  const cache = path.resolve(options.cacheDir ?? path.join(os.tmpdir(), "openpitstop-external-bench"));
  const filter = options.filter?.trim().toLowerCase();
  const selected = filter
    ? corpus.repos.filter((repo) => (repo.id + " " + repo.title).toLowerCase().includes(filter))
    : corpus.repos;
  if (!selected.length) throw new Error('no external repo matches the filter "' + options.filter + '"');
  const repos: ExternalRepoResult[] = [];
  for (const spec of selected) {
    repos.push(await runOneExternalRepo(spec, cache, options.offline, options.interproceduralTaint));
  }
  const ok = repos.filter((repo) => repo.status === "ok");
  const summary = aggregate(ok);
  return {
    schemaVersion: 1,
    corpus: corpus.corpus,
    generatedAt: new Date().toISOString(),
    root,
    cache,
    measuredAt: corpus.measuredAt,
    method: corpus.method,
    engines: options.interproceduralTaint === false ? ["pattern-rules"] : ["pattern-rules", "interprocedural-taint"],
    repos,
    summary: {
      ...summary,
      repos: repos.length,
      labeledRepos: ok.filter((repo) => repo.labels.length > 0).length,
      labels: ok.reduce((n, repo) => n + repo.labels.length, 0),
    },
    limits: LIMITS,
  };
}

export function pct(value: number | null): string {
  return value === null ? "n/a" : Math.round(value * 1000) / 10 + "%";
}

function externalLabelsSummaryLine(repo: ExternalRepoResult): string {
  return (
    "  labels " +
    repo.truePositives +
    "/" +
    repo.labels.length +
    " detected - precision " +
    pct(repo.precision) +
    " - recall " +
    pct(repo.recall) +
    " - " +
    repo.falsePositives +
    " false positive(s) - " +
    repo.outsideScope +
    " outside scope"
  );
}

function externalScopeLine(repo: ExternalRepoResult): string {
  return (
    "  scope " +
    repo.scopeFiles +
    " file(s), " +
    repo.scopeLines +
    " LOC - " +
    (repo.falsePositivesPerKLOC === null ? "n/a" : repo.falsePositivesPerKLOC) +
    " false positive(s) per 1k LOC"
  );
}

function externalCategoriesLine(repo: ExternalRepoResult): string {
  return (
    "  categories: " +
    repo.byCategory
      .map(
        (category) =>
          category.category +
          " " +
          category.truePositives +
          "/" +
          category.labels +
          " labels, " +
          category.falsePositives +
          " FP",
      )
      .join("; ")
  );
}

function externalLabelLine(label: ExternalLabelResult): string {
  if (label.matched) {
    return "  OK " + label.class + " @ " + label.file + (label.matchedBy?.line ? ":" + label.matchedBy.line : "");
  }
  return (
    "  MISS " +
    label.class +
    " @ " +
    label.file +
    (label.lines?.length ? ":" + label.lines.join(",") : "") +
    " - missed"
  );
}

function externalFalsePositiveLine(finding: ExternalFinding): string {
  return (
    "  FP " +
    finding.category +
    " @ " +
    finding.file +
    (finding.line ? ":" + finding.line : "") +
    " - unmatched (counted false positive)"
  );
}

function pushExternalRepoLines(lines: string[], repo: ExternalRepoResult): void {
  lines.push(repo.title + " (" + repo.id + ") - " + repo.verdict.toUpperCase());
  lines.push(
    "  " + repo.license + " - " + (repo.commit?.slice(0, 12) ?? "no commit") + " - " + repo.durationMs + " ms",
  );
  if (repo.note) lines.push("  note: " + repo.note);
  if (repo.status !== "ok") {
    lines.push("  " + repo.status + ": " + (repo.note ?? "unknown error"));
    lines.push("");
    return;
  }
  lines.push(externalLabelsSummaryLine(repo));
  lines.push(externalScopeLine(repo));
  if (repo.byCategory.length) lines.push(externalCategoriesLine(repo));
  for (const label of repo.labels) lines.push(externalLabelLine(label));
  for (const finding of repo.falsePositiveFindings) lines.push(externalFalsePositiveLine(finding));
  lines.push("");
}

function externalOverallLine(report: ExternalBenchReport): string {
  const s = report.summary;
  return (
    "Overall: " +
    s.truePositives +
    "/" +
    s.labels +
    " labels detected - precision " +
    pct(s.precision) +
    " - recall " +
    pct(s.recall) +
    " - " +
    s.falsePositives +
    " false positive(s) - " +
    s.scopeLines +
    " LOC - " +
    (s.falsePositivesPerKLOC === null ? "n/a" : s.falsePositivesPerKLOC) +
    " FP/1k LOC"
  );
}

export function renderExternalReport(report: ExternalBenchReport): string {
  const lines: string[] = [];
  lines.push("External benchmark - " + report.corpus);
  lines.push(report.repos.length + " pinned repo(s) - measured " + report.measuredAt);
  lines.push(report.method);
  lines.push("");
  for (const repo of report.repos) pushExternalRepoLines(lines, repo);
  lines.push(externalOverallLine(report));
  lines.push("");
  lines.push("Limits:");
  for (const limit of report.limits) lines.push("- " + limit);
  return lines.join("\n");
}

function markdownRepoRow(repo: ExternalRepoResult): string {
  return (
    "| " +
    repo.title +
    " | " +
    repo.license +
    " | " +
    (repo.commit?.slice(0, 12) ?? "-") +
    " | " +
    repo.labels.length +
    " | " +
    repo.truePositives +
    " | " +
    pct(repo.precision) +
    " | " +
    pct(repo.recall) +
    " | " +
    repo.falsePositives +
    " | " +
    repo.scopeLines +
    " | " +
    (repo.falsePositivesPerKLOC === null ? "n/a" : repo.falsePositivesPerKLOC) +
    " | " +
    repo.verdict +
    " |"
  );
}

function markdownSummaryLine(report: ExternalBenchReport): string {
  const s = report.summary;
  return (
    "**Overall:** " +
    s.truePositives +
    "/" +
    s.labels +
    " labels detected, precision " +
    pct(s.precision) +
    ", recall " +
    pct(s.recall) +
    ", " +
    s.falsePositives +
    " false positive(s), " +
    s.scopeLines +
    " scope LOC, " +
    (s.falsePositivesPerKLOC === null ? "n/a" : s.falsePositivesPerKLOC) +
    " false positives per 1k LOC.\n"
  );
}

function markdownCategoryRow(category: ExternalCategoryStats): string {
  return (
    "| " +
    category.category +
    " | " +
    category.findings +
    " | " +
    category.truePositives +
    " | " +
    category.falsePositives +
    " | " +
    category.detectedLabels +
    " / " +
    category.labels +
    " | " +
    category.missedLabels +
    " | " +
    pct(category.precision) +
    " | " +
    pct(category.recall) +
    " |"
  );
}

function pushMarkdownCategorySection(lines: string[], report: ExternalBenchReport): void {
  const s = report.summary;
  if (!s.byCategory.length) return;
  lines.push("## Per-category\n");
  lines.push("| Category | Findings | True positives | False positives | Labels detected / total | Missed labels | Precision | Recall |");
  lines.push("|---|---|---|---|---|---|---|---|");
  for (const category of s.byCategory) lines.push(markdownCategoryRow(category));
  lines.push("");
}

function markdownLabelLine(label: ExternalLabelResult): string {
  return (
    "- " +
    (label.matched ? "OK" : "MISS") +
    " " +
    label.class +
    " @ " +
    label.file +
    (label.matchedBy?.line ? ":" + label.matchedBy.line : "") +
    (label.matched ? "" : " - missed")
  );
}

function pushMarkdownLabelSection(lines: string[], report: ExternalBenchReport): void {
  lines.push("## Labels\n");
  for (const repo of report.repos) {
    if (repo.status !== "ok") continue;
    lines.push("### " + repo.title + "\n");
    for (const label of repo.labels) lines.push(markdownLabelLine(label));
    lines.push("");
  }
}

export function renderExternalMarkdown(report: ExternalBenchReport): string {
  const lines: string[] = [];
  lines.push("# External pinned-repository benchmark\n");
  lines.push("Corpus: " + report.corpus + " - measured " + report.measuredAt + "\n");
  lines.push(report.method + "\n");
  lines.push("| Repository | License | Commit | Labels | Detected | Precision | Recall | False positives | Scope LOC | FP / 1k LOC | Verdict |");
  lines.push("|---|---|---|---|---|---|---|---|---|---|---|");
  for (const repo of report.repos) lines.push(markdownRepoRow(repo));
  lines.push("");
  lines.push(markdownSummaryLine(report));
  pushMarkdownCategorySection(lines, report);
  pushMarkdownLabelSection(lines, report);
  lines.push("## Limits\n");
  for (const limit of report.limits) lines.push("- " + limit);
  return lines.join("\n");
}

export function externalFailures(report: ExternalBenchReport): string[] {
  return report.repos
    .filter(
      (repo) =>
        repo.status === "ok" && (repo.verdict === "partial" || repo.verdict === "missed" || repo.verdict === "noisy"),
    )
    .map((repo) => repo.id + ": " + repo.verdict);
}
