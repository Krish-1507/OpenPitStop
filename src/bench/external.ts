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

async function ensureCheckout(
  spec: ExternalRepoSpec,
  cacheRoot: string,
  offline: boolean,
): Promise<{ dir: string; commit: string; note?: string }> {
  if (spec.localPath) {
    if (!fs.existsSync(spec.localPath) || !fs.statSync(spec.localPath).isDirectory()) {
      throw new Error("localPath does not exist: " + spec.localPath);
    }
    const rev = await safeExecAsync("git", ["rev-parse", "HEAD"], spec.localPath, 30000);
    const sha = rev.code === 0 ? rev.stdout.trim() : null;
    if (spec.commit && sha !== spec.commit) {
      throw new Error("localPath is " + (sha ?? "not a git checkout") + ", expected pinned commit " + spec.commit);
    }
    return { dir: spec.localPath, commit: sha ?? "local", note: "localPath override" };
  }
  const key = sanitize(spec.id) + "-" + (spec.commit ?? "head").slice(0, 12);
  const dir = path.join(cacheRoot, key);
  const current = async (): Promise<string | null> => {
    try {
      const r = await safeExecAsync("git", ["rev-parse", "HEAD"], dir, 30000);
      return r.code === 0 ? r.stdout.trim() : null;
    } catch {
      return null;
    }
  };
  const matches = (sha: string | null): boolean =>
    !!sha && (!spec.commit || sha === spec.commit || sha.startsWith(spec.commit));
  if (fs.existsSync(dir)) {
    const sha = await current();
    if (matches(sha)) return { dir, commit: sha as string, note: "cache hit" };
    if (offline)
      throw new Error(
        "offline cache miss: " + dir + " is " + (sha ?? "not a git checkout") + ", expected " + (spec.commit ?? "HEAD"),
      );
  } else if (offline) {
    throw new Error("offline cache miss: " + dir + " does not exist");
  }
  const cloned = !fs.existsSync(dir);
  if (cloned) {
    fs.mkdirSync(cacheRoot, { recursive: true });
    const clone = await safeExecAsync("git", ["clone", "--depth", "1", spec.url, dir], cacheRoot, 300000);
    if (clone.code !== 0) throw new Error("git clone failed: " + firstLine(clone.stderr || clone.stdout));
  }
  let head = await current();
  if (spec.commit && !matches(head)) {
    const fetched = await safeExecAsync("git", ["fetch", "--depth", "1", "origin", spec.commit], dir, 300000);
    if (fetched.code !== 0) {
      throw new Error(
        "pinned commit " + spec.commit + " is not fetchable: " + firstLine(fetched.stderr || fetched.stdout),
      );
    }
    const checkedOut = await safeExecAsync("git", ["checkout", "--detach", spec.commit], dir, 120000);
    if (checkedOut.code !== 0)
      throw new Error("could not check out " + spec.commit + ": " + firstLine(checkedOut.stderr || checkedOut.stdout));
    head = await current();
  }
  if (!matches(head)) throw new Error("checkout is " + (head ?? "unknown") + ", expected " + (spec.commit ?? "HEAD"));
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

export function assessExternalRepo(
  spec: ExternalRepoSpec,
  findings: ExternalFinding[],
  commit: string,
  durationMs: number,
  note?: string,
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
    verdict,
    durationMs,
  };
}

function aggregate(rows: { truePositives: number; falsePositives: number; falseNegatives: number }[]): {
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number | null;
  recall: number | null;
} {
  const truePositives = rows.reduce((n, row) => n + row.truePositives, 0);
  const falsePositives = rows.reduce((n, row) => n + row.falsePositives, 0);
  const falseNegatives = rows.reduce((n, row) => n + row.falseNegatives, 0);
  return {
    truePositives,
    falsePositives,
    falseNegatives,
    precision: truePositives + falsePositives === 0 ? null : truePositives / (truePositives + falsePositives),
    recall: truePositives + falseNegatives === 0 ? null : truePositives / (truePositives + falseNegatives),
  };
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
    const start = performance.now();
    const fetched = await ensureCheckout(spec, cache, options.offline === true).then(
      (value) => ({ value, error: undefined as Error | undefined }),
      (error: Error) => ({ value: undefined, error }),
    );
    if (fetched.error || !fetched.value) {
      repos.push({
        id: spec.id,
        title: spec.title,
        url: spec.url,
        license: spec.license,
        status: options.offline ? "skipped" : "error",
        ...(spec.commit ? { expectedCommit: spec.commit } : {}),
        note: (fetched.error as Error).message,
        labels: [],
        findings: [],
        falsePositiveFindings: [],
        outsideScope: 0,
        truePositives: 0,
        falsePositives: 0,
        falseNegatives: 0,
        precision: null,
        recall: null,
        verdict: options.offline ? "skipped" : "error",
        durationMs: Math.round(performance.now() - start),
      });
      continue;
    }
    const checkout = fetched.value;
    const normalizeAll = (scan: (dir: string) => ScanIssue[]) => {
      const seen = new Set<string>();
      return scan(checkout.dir)
        .map((issue) => normalizeFinding(checkout.dir, issue))
        .filter((finding): finding is ExternalFinding => finding !== null)
        .filter((finding) => {
          const key = findingKey(finding);
          if (seen.has(key)) return false;
          seen.add(key);
          return true;
        });
    };
    try {
      const scan = options.interproceduralTaint === false ? analyzeSecurityStatic : analyzeSecurityPipeline;
      repos.push(
        assessExternalRepo(
          spec,
          normalizeAll(scan),
          checkout.commit,
          Math.round(performance.now() - start),
          checkout.note,
        ),
      );
    } catch (error) {
      repos.push({
        id: spec.id,
        title: spec.title,
        url: spec.url,
        license: spec.license,
        status: "error",
        commit: checkout.commit,
        ...(spec.commit ? { expectedCommit: spec.commit } : {}),
        note: (error as Error).message,
        labels: [],
        findings: [],
        falsePositiveFindings: [],
        outsideScope: 0,
        truePositives: 0,
        falsePositives: 0,
        falseNegatives: 0,
        precision: null,
        recall: null,
        verdict: "error",
        durationMs: Math.round(performance.now() - start),
      });
    }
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
      repos: repos.length,
      labeledRepos: ok.filter((repo) => repo.labels.length > 0).length,
      labels: ok.reduce((n, repo) => n + repo.labels.length, 0),
      ...summary,
    },
    limits: LIMITS,
  };
}

export function pct(value: number | null): string {
  return value === null ? "n/a" : Math.round(value * 1000) / 10 + "%";
}

export function renderExternalReport(report: ExternalBenchReport): string {
  const lines: string[] = [];
  lines.push("External benchmark - " + report.corpus);
  lines.push(report.repos.length + " pinned repo(s) - measured " + report.measuredAt);
  lines.push(report.method);
  lines.push("");
  for (const repo of report.repos) {
    lines.push(repo.title + " (" + repo.id + ") - " + repo.verdict.toUpperCase());
    lines.push(
      "  " + repo.license + " - " + (repo.commit?.slice(0, 12) ?? "no commit") + " - " + repo.durationMs + " ms",
    );
    if (repo.note) lines.push("  note: " + repo.note);
    if (repo.status !== "ok") {
      lines.push("  " + repo.status + ": " + (repo.note ?? "unknown error"));
      lines.push("");
      continue;
    }
    lines.push(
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
        " outside scope",
    );
    for (const label of repo.labels) {
      if (label.matched) {
        lines.push(
          "  OK " + label.class + " @ " + label.file + (label.matchedBy?.line ? ":" + label.matchedBy.line : ""),
        );
      } else {
        lines.push(
          "  MISS " +
            label.class +
            " @ " +
            label.file +
            (label.lines?.length ? ":" + label.lines.join(",") : "") +
            " - missed",
        );
      }
    }
    for (const finding of repo.falsePositiveFindings) {
      lines.push(
        "  FP " +
          finding.category +
          " @ " +
          finding.file +
          (finding.line ? ":" + finding.line : "") +
          " - unmatched (counted false positive)",
      );
    }
    lines.push("");
  }
  const s = report.summary;
  lines.push(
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
      " false positive(s)",
  );
  lines.push("");
  lines.push("Limits:");
  for (const limit of report.limits) lines.push("- " + limit);
  return lines.join("\n");
}

export function renderExternalMarkdown(report: ExternalBenchReport): string {
  const lines: string[] = [];
  lines.push("# External pinned-repository benchmark\n");
  lines.push("Corpus: " + report.corpus + " - measured " + report.measuredAt + "\n");
  lines.push(report.method + "\n");
  lines.push("| Repository | License | Commit | Labels | Detected | Precision | Recall | False positives | Verdict |");
  lines.push("|---|---|---|---|---|---|---|---|---|");
  for (const repo of report.repos) {
    lines.push(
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
        repo.verdict +
        " |",
    );
  }
  const s = report.summary;
  lines.push("");
  lines.push(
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
      " false positive(s).\n",
  );
  lines.push("## Labels\n");
  for (const repo of report.repos) {
    if (repo.status !== "ok") continue;
    lines.push("### " + repo.title + "\n");
    for (const label of repo.labels) {
      lines.push(
        "- " +
          (label.matched ? "OK" : "MISS") +
          " " +
          label.class +
          " @ " +
          label.file +
          (label.matchedBy?.line ? ":" + label.matchedBy.line : "") +
          (label.matched ? "" : " - missed"),
      );
    }
    lines.push("");
  }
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
