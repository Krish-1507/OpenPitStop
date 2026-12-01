import { candidateRun } from "../candidate.js";
import { Command } from "commander";
import chalk, { type ChalkInstance } from "chalk";
import boxen from "boxen";
import { printNextCard } from "./next.js";
import path from "node:path";
import fs from "node:fs";
import { runAllAnalyzers } from "../analyzers/index.js";
import { runLedgerAnalyzer } from "../analyzers/ledger/index.js";
import { runAudit } from "../audit/run.js";
import { grade as auditGrade } from "../audit/score.js";
import { runVerifyStack } from "../verify/stack.js";
import { checkScanReuse, scanInputs, snapshotRepo } from "../scanCache.js";
import { correlate } from "../graph/correlate.js";
import { relevantEntriesForFiles, type MemoryType } from "../memory/store.js";
import { stampFindings, findingIdFor } from "../repro/ids.js";
import { computeScore, type ScoreResult } from "../report/score.js";
import { createSpinner } from "../ui/spinner.js";
import { seal } from "../evidence.js";
import { applySuppressions } from "../findings/suppressions.js";
import type { ScanCheck, ScanCheckStatus, ScanGate, ScanGateFailOn, ScanResult } from "../analyzers/types.js";
import { SEVERITY_ORDER, type AuditReport, type FindingSeverity } from "../audit/types.js";
import type { StackLayerResult, StackResult } from "../verify/stack.js";

function memTypeColor(t: MemoryType): (s: string) => string {
  switch (t) {
    case "decision":
      return chalk.cyan;
    case "fix":
      return chalk.green;
    case "rejection":
      return chalk.red;
  }
}

function rel(repo: string, p?: string): string {
  return p ? path.relative(repo, path.resolve(repo, p)) : "";
}

function label(text: string): string {
  return chalk.bold(text.padEnd(17));
}

function scorePaint(s: ScoreResult): ChalkInstance {
  switch (s.grade[0]) {
    case "A": return chalk.greenBright;
    case "B":
    case "C": return chalk.yellow;
    default: return chalk.red;
  }
}

/**
 * One-line fix for a category that printed "skipped" because a dependency was
 * missing. Doubles as `pitstop doctor`-lite, right inside the box, so a fresh
 * machine's first scan never looks like the product is half-missing.
 */
const SKIPPED_HINTS: [RegExp, string][] = [
  [/jscpd not found/i, "install: npm i -g jscpd"],
  [/pa11y\/axe/i, "install: npm i -g pa11y (falls back to static JSX lint)"],
  [/pa11y/i, "install: npm i -g pa11y"],
  [/unsupported language/i, "install: npm i -g gitleaks · pip install semgrep"],
  [/semgrep can?t/i, "install: pip install semgrep"],
];

function skipHint(note?: string): string {
  if (!note) return "";
  for (const [re, hint] of SKIPPED_HINTS) if (re.test(note)) return hint;
  return "";
}

function skippedLine(status: string, note?: string): string {
  const hint = skipHint(note);
  return `skipped — ${note ?? "unavailable"}${hint ? ` · ${chalk.cyan(hint)}` : ""}`;
}

export function renderBox(r: ScanResult): string {
  const lines: string[] = [];

  const sc = computeScore(r);
  const paint = scorePaint(sc);
  const skippedHint = sc.cap
    ? chalk.yellow(` · capped at ${sc.cap.value}: ${sc.cap.reasons.join(", ")}`)
    : sc.analyzed < sc.total
      ? chalk.dim(` · ${sc.total - sc.analyzed} skipped · measured categories only`)
      : "";
  const failedVerification =
    r.verification?.layers.filter(
      (layer) =>
        (layer.kind === "typecheck" || layer.kind === "lint" || layer.kind === "build") &&
        layer.status === "FAIL",
    ) ?? [];
  const verificationHint =
    failedVerification.length > 0
      ? chalk.red(` · ${failedVerification.map((layer) => layer.kind).join("+")} failed`)
      : "";
  if (r.audit && r.audit.coverage.sourceFiles === 0) {
    lines.push(`${label("OpenPitStop Score")}: ${chalk.dim("not scored — no auditable source files")}`);
  } else {
    lines.push(
      `${label("OpenPitStop Score")}: ${paint.bold(`${sc.score}/100 (${sc.grade})`)}${verificationHint}${skippedHint}`,
    );
  }
  lines.push("");

  const dg = r.dependencyGraph;
  if (dg.status === "ok") {
    if (dg.circular.length > 0) {
      const cyc = dg.circular[0].map((f) => rel(r.repo, f)).join(" → ");
      lines.push(
        `${label("Dependency Graph")}: ${chalk.red(`${dg.circular.length} circular`)} — ${cyc}`,
      );
    } else {
      const top = dg.mostDependedOn[0];
      const topStr = top ? `${top.file} (${top.count} dependents)` : "no hubs";
      lines.push(
        `${label("Dependency Graph")}: ${chalk.green("0 circular")} — clean · ${topStr} · ${dg.orphans.length} orphans`,
      );
    }
  } else {
    lines.push(
      `${label("Dependency Graph")}: ${chalk.yellow(skippedLine(dg.status, dg.note))}`,
    );
  }

  const securityClusterCount = r.clusters.filter((c) =>
    [c.rootCause, ...c.symptoms].some((f) => f.source === "security"),
  ).length;
  const clusteredSecurity = r.clusters.reduce(
    (n, c) =>
      n + [c.rootCause, ...c.symptoms].filter((f) => f.source === "security").length,
    0,
  );
  const sec = r.security;
  if (sec.status === "ok") {
    if (sec.issues.length > 0) {
      if (securityClusterCount > 0) {
        lines.push(
          `${label("Security")}: ${chalk.red(`${securityClusterCount} root cause(s)`)} → ${clusteredSecurity} symptoms (see below)`,
        );
      } else {
        const i = sec.issues[0];
        const loc = i.file
          ? ` (${rel(r.repo, i.file)}${i.line ? ":" + i.line : ""})`
          : "";
        lines.push(
          `${label("Security")}: ${chalk.red(`${sec.issues.length} issues`)} — ${i.severity} ${i.type}: ${i.description}${loc} [${chalk.dim(findingIdFor("security", i.type, i.file, i.description))}]`,
        );
      }    } else {
      lines.push(`${label("Security")}: ${chalk.green("0 issues")} — clean`);
    }
  } else {
    lines.push(
      `${label("Security")}: ${chalk.yellow(skippedLine(sec.status, sec.note))}`,
    );
  }

  if (r.dismissed && r.dismissed.length > 0) {
    lines.push(
      `${label("Dismissed")}: ${chalk.yellow(`${r.dismissed.length} suppressed`)} — kept for audit; excluded from the score`,
    );
  }

  const lg = r.ledger;
  if (lg) {
    if (lg.status === "ok") {
      const proven = lg.evidence.filter((e) => e.doubleCharged);
      if (proven.length > 0) {
        const e = proven[0];
        const evFile = e.evidenceFile
          ? rel(r.repo, e.evidenceFile)
          : "";
        lines.push(
          `${label("Ledger")}: ${chalk.red(`PROVEN: ${e.summary}`)} — see ${chalk.dim(evFile)} for full request/response logs`,
        );
      } else {
        lines.push(
          `${label("Ledger")}: ${chalk.green(`${lg.endpoints.length} endpoint(s) probed`)} — 0 double-charges (idempotency holds)`,
        );
      }
    } else {
      lines.push(
        `${label("Ledger")}: ${chalk.yellow(lg.status)} — ${lg.note ?? "ledger mode aborted"}`,
      );
    }
  }

  if (r.clusters.length > 0) {
    lines.push("");
    const totalSymptoms = r.clusters.reduce((s, c) => s + c.symptoms.length, 0);
    lines.push(
      `${label("Root Causes")}: ${r.clusters.length} root cause(s) → ${totalSymptoms} symptom(s)`,
    );
    r.clusters.slice(0, 3).forEach((c, i) => {
      const rc = `${c.rootCause.severity.toUpperCase()} ${c.rootCause.type}${c.rootCause.id ? ` [${c.rootCause.id}]` : ""}`;
      const shared = c.sharedFiles.slice(0, 3).join(", ");
      lines.push(`    ${i + 1}. ${chalk.red(rc)}: ${c.rootCause.description}`);
      lines.push(
        `       → ${c.symptoms.length} symptom(s) · shared: ${chalk.dim(shared)}`,
      );
      const mem = relevantEntriesForFiles(r.repo, c.sharedFiles);
      for (const m of mem.slice(0, 3)) {
        const mc = memTypeColor(m.type);
        lines.push(
          `       ${chalk.dim("↳ recall:")} ${mc(m.type)} — ${m.summary}`,
        );
      }
    });
  }

  const dup = r.duplication;
  if (dup.status === "ok") {
    if (dup.cloneCount > 0) {
      const top = dup.clones[0];
      const files = top?.files.map((f) => rel(r.repo, f)).join(", ") ?? "";
      lines.push(
        `${label("Duplication")}: ${chalk.red(`${dup.cloneCount} clones`)} — ${files}`,
      );
    } else {
      lines.push(`${label("Duplication")}: ${chalk.green("0 clones")} — clean`);
    }
  } else {
    lines.push(
      `${label("Duplication")}: ${chalk.yellow(skippedLine(dup.status, dup.note))}`,
    );
  }

  const t = r.tests;
  if (t.status === "ok") {
    const cov = t.coverage != null ? `, ${t.coverage}% cov` : "";
    const body =
      t.failed > 0
        ? chalk.red(`${t.failed} failed`) + ` / ${t.total}`
        : chalk.green(`${t.passed}/${t.total} passed`);
    lines.push(
      `${label("Tests")}: ${body} — ${t.durationMs}ms${cov}`,
    );
  } else {
    lines.push(
      `${label("Tests")}: ${chalk.yellow(skippedLine(t.status, t.note))}`,
    );
  }

  const p = r.perf;
  if (p.status === "ok") {
    const kb = p.bundleSizeBytes != null ? `${(p.bundleSizeBytes / 1024).toFixed(1)} KB` : "—";
    const sizeLabel = p.bundleKind === "build-output" ? "output" : "bundle";
    const output =
      p.bundleKind === "js-css" && p.buildOutputSizeBytes != null && p.buildOutputSizeBytes !== p.bundleSizeBytes
        ? ` · output ${(p.buildOutputSizeBytes / 1024).toFixed(1)} KB`
        : "";
    lines.push(
      `${label("Performance")}: ${chalk.green(`build ${p.buildTimeMs}ms`)} — ${sizeLabel} ${kb}${output}`,
    );
  } else {
    lines.push(
      `${label("Performance")}: ${chalk.yellow(skippedLine(p.status, p.note))}`,
    );
  }

  const a = r.accessibility;
  if (a.status === "ok") {
    const sev =
      a.issues.length > 0 &&
      a.issues.some((i) => i.severity === "high" || i.severity === "critical");
    const body =
      a.issues.length > 0
        ? sev
          ? chalk.red(`${a.issues.length} issues`)
          : chalk.yellow(`${a.issues.length} issues`)
        : chalk.green("clean");
    const eng = a.engine ? ` · ${a.engine}` : "";
    lines.push(`${label("Accessibility")}: ${body}${eng}`);
  } else {
    lines.push(
      `${label("Accessibility")}: ${chalk.yellow(skippedLine(a.status, a.note))}`,
    );
  }

  const reliab = r.reliability;
  if (reliab.status === "ok") {
    const flaky =
      reliab.flakyTests.length > 0
        ? chalk.red(`${reliab.flakyTests.length} flaky`)
        : chalk.green("0 flaky");
    const smells =
      reliab.raceSmells.length > 0
        ? chalk.yellow(`${reliab.raceSmells.length} race smell(s)`)
        : chalk.green("0 race smells");
    const runs = reliab.runs > 0 ? ` · ${reliab.runs} runs` : "";
    lines.push(`${label("Reliability")}: ${flaky} · ${smells}${runs}`);
  } else {
    lines.push(
      `${label("Reliability")}: ${chalk.yellow(skippedLine(reliab.status, reliab.note))}`,
    );
  }

  const dx = r.devex;
  if (dx.status === "ok") {
    const unused =
      dx.unusedExports.length > 0
        ? chalk.yellow(`${dx.unusedExports.length} unused export(s)`)
        : chalk.green("0 unused exports");
    const dups =
      dx.duplicateFunctions.length > 0
        ? chalk.yellow(`${dx.duplicateFunctions.length} dup function(s)`)
        : chalk.green("0 dup functions");
    lines.push(`${label("Devex")}: ${unused} · ${dups}`);
  } else {
    lines.push(
      `${label("Devex")}: ${chalk.yellow(skippedLine(dx.status, dx.note))}`,
    );
  }

  if (r.audit) {
    const audit = r.audit;
    const active = audit.findings.filter((finding) => finding.lifecycle !== "suppressed" && finding.lifecycle !== "resolved");
    lines.push("");
    if (!audit.score.scored || audit.score.overall === null) {
      lines.push(`${label("Structural audit")}: ${chalk.dim("not scored — no auditable source files")}`);
    } else {
      const paint = audit.score.overall >= 80 ? chalk.green : audit.score.overall >= 70 ? chalk.yellow : chalk.red;
      const cap = audit.score.cap ? chalk.yellow(` · capped at ${audit.score.cap.value}: ${audit.score.cap.reason}`) : "";
      lines.push(
        `${label("Structural audit")}: ${paint.bold(`${audit.score.overall}/100 (${auditGrade(audit.score.overall)})`)} · confidence ${audit.score.confidence} ${audit.score.band} · ${active.length} active finding(s)${cap}`,
      );
    }
    lines.push(
      `${label("Audit coverage")}: ${audit.coverage.indexed}/${audit.coverage.sourceFiles} files · ${audit.coverage.languages.length} language group(s) · ${audit.coverage.wholeRepository ? "whole repository" : "partial"}`,
    );
  }
  if (r.checks && r.checks.length > 0) {
    const passed = r.checks.filter((check) => check.status === "passed").length;
    const failed = r.checks.filter((check) => check.status === "failed" || check.status === "error").length;
    const attention = r.checks.filter((check) => check.status === "attention").length;
    const skipped = r.checks.filter((check) => check.status === "skipped" || check.status === "not-run").length;
    lines.push("");
    lines.push(
      `${label("Checks")}: ${chalk.green(`${passed} passed`)} · ${chalk.red(`${failed} failed`)} · ${chalk.yellow(`${attention} attention`)} · ${chalk.dim(`${skipped} skipped/not-run`)}`,
    );
    lines.push(renderCheckMatrix(r));
  }
  if (r.gate) {
    lines.push("");
    lines.push(
      `${label("CI gate")}: ${r.gate.passed ? chalk.green("PASSED") : chalk.red("FAILED")}` +
        (r.gate.failOn ? chalk.dim(` · fail-on ${r.gate.failOn}`) : "") +
        (r.gate.minScore !== undefined ? chalk.dim(` · min-score ${r.gate.minScore}`) : ""),
    );
    for (const reason of r.gate.reasons.slice(0, 4)) lines.push(`  ${chalk.red("•")} ${reason}`);
    if (r.gate.reasons.length > 4) lines.push(chalk.dim(`  … ${r.gate.reasons.length - 4} more`));
  }

  const content =
    lines.join("\n") +
    "\n\n  " +
    chalk.bold('Next: pitstop ask "what should I do next"');

  return boxen(content, {
    title: " PITSTOP — Repository Scan Complete ",
    titleAlignment: "center",
    borderStyle: "double",
    padding: 1,
    borderColor: "cyan",
  });
}

export interface RunScanOptions {
  ledger?: boolean;
  reliabilityRuns?: number;
  reuse?: boolean;
  /** Run the deep engineering audit plus typecheck/lint. CLI `pitstop scan` sets this. */
  complete?: boolean;
  /** Opt-in CI gate; stored with the scan evidence when requested. */
  gate?: ScanGateOptions;
}

/**
 * Reuse a sealed baseline when its content snapshot and scan inputs still match.
 * Hashing has a local I/O cost; analyzers and model calls do not run on a hit.
 */
export function reuseScan(repo: string, opts: RunScanOptions = {}): ScanResult | null {
  return checkScanReuse(repo, opts).scan ?? null;
}

/**
 * Persist a scan result into .pitstop: the timestamped history file plus the
 * live scan-latest.json, both sealed with the evidence signature (`pitstop
 * verify`/`gate` check it and flag any post-write editing as tampering).
 */
export interface PersistScanOptions {
  /** Refresh scan-latest.json only; do not create a new history artifact. */
  latestOnly?: boolean;
  /** Timestamped history files kept after a fresh scan. */
  retain?: number;
}

const SCAN_HISTORY_RETAIN = 20;

export function persistScan(repo: string, result: ScanResult, options: PersistScanOptions = {}): { file: string } {
  const sealed = seal(result, `pitstop scan result for ${repo}`);

  const outDir = path.join(repo, ".pitstop");
  fs.mkdirSync(outDir, { recursive: true });
  const latest = path.join(outDir, "scan-latest.json");
  const json = JSON.stringify(sealed, null, 2);
  if (options.latestOnly) {
    fs.writeFileSync(latest, json);
    return { file: latest };
  }
  const ts = (result.timestamp || new Date().toISOString()).replace(/[:.]/g, "-");
  const file = path.join(outDir, `scan-${ts}.json`);
  fs.writeFileSync(file, json);
  fs.writeFileSync(latest, json);
  pruneScanHistory(outDir, options.retain ?? SCAN_HISTORY_RETAIN);
  return { file };
}

function pruneScanHistory(outDir: string, retain: number): void {
  const keep = Math.max(1, Math.floor(retain));
  let names: string[];
  try {
    names = fs
      .readdirSync(outDir)
      .filter((name) => /^scan-.*\.json$/.test(name) && name !== "scan-latest.json")
      .sort()
      .reverse();
  } catch {
    return;
  }
  for (const name of names.slice(keep)) {
    try {
      fs.rmSync(path.join(outDir, name), { force: true });
    } catch {
      // Retention is best-effort; a locked old artifact must not fail a scan.
    }
  }
}

async function runScanImpl(
  repo: string,
  opts: RunScanOptions = {},
): Promise<{ result: ScanResult; file: string }> {
  if (opts.reuse) {
    const cached = reuseScan(repo, opts);
    if (cached) return { result: cached, file: path.join(repo, ".pitstop", "scan-latest.json") };
  }
  const before = snapshotRepo(repo);
  const inputs = scanInputs(opts, repo);
  const result = await runAllAnalyzers(repo, { reliabilityRuns: opts.reliabilityRuns });

  // Ledger mode is invasive (it boots the app and probes live endpoints), so it
  // never runs unless explicitly requested via `--ledger`.
  if (opts?.ledger) {
    result.ledger = await runLedgerAnalyzer(repo);
  }
  // Stable finding ids first, so clusters and scan-latest.json carry the ids
  // that `pitstop repro <id>` (and committed repro tests) reference.
  stampFindings(result);
  applySuppressions(repo, result);

  const { clusters } = correlate(repo, result);
  result.clusters = clusters;

  // The complete CLI scan also runs the deep engineering audit and the
  // verification layers the analyzer pass does not cover (typecheck/lint).
  // A failure here is recorded as a failed check, never as a failed scan.
  let auditError: string | undefined;
  let verificationError: string | undefined;
  if (opts.complete) {
    try {
      const audit = await runAudit(repo, { mode: "deep", scope: [], useCache: true, persist: true });
      result.audit = audit.report;
    } catch (error) {
      auditError = (error as Error).message;
    }
    try {
      result.verification = await runVerifyStack({ repo, only: ["typecheck", "lint"] });
    } catch (error) {
      verificationError = (error as Error).message;
    }
    result.checks = buildScanChecks(result, { audit: auditError, verification: verificationError });
  }
  if (opts.gate) result.gate = evaluateScanGate(result, opts.gate);

  const after = snapshotRepo(repo);
  if (before && after && before.digest === after.digest && inputs === scanInputs(opts, repo) && !opts.ledger) {
    result.cache = { schema: 1, inputs, snapshot: after };
  }

  const { file } = persistScan(repo, result);
  return { result, file };
}

/**
 * Identify-and-solve: every security finding printed with its exact fix, so
 * the terminal output is a worklist, not a scare.
 */
function baseCheckStatus(status: "ok" | "skipped" | "error"): ScanCheckStatus {
  return status === "ok" ? "passed" : status === "skipped" ? "skipped" : "error";
}

function findingCheckStatus(issues: { severity: string }[]): ScanCheckStatus {
  if (issues.some((issue) => issue.severity === "critical" || issue.severity === "high")) return "failed";
  return issues.length > 0 ? "attention" : "passed";
}

function auditCheck(audit: AuditReport): ScanCheck {
  if (audit.coverage.sourceFiles === 0 || !audit.score.scored || audit.score.overall === null) {
    return {
      id: "audit",
      label: "Structural audit",
      status: "skipped",
      summary: "not scored — no auditable source files",
      detail: "The repository has no source file the audit can index; a clean score would be invented.",
      durationMs: audit.durationMs,
    };
  }
  const active = audit.findings.filter((finding) => finding.lifecycle !== "suppressed" && finding.lifecycle !== "resolved");
  const severe = active.filter(
    (finding) => finding.confirmation === "confirmed" && (finding.severity === "critical" || finding.severity === "high"),
  );
  const overall = audit.score.overall;
  const status: ScanCheckStatus =
    severe.length > 0 || overall < 70 ? "failed" : active.length > 0 || overall < 80 ? "attention" : "passed";
  return {
    id: "audit",
    label: "Engineering quality audit",
    status,
    summary: overall + "/100 (" + auditGrade(overall) + ") — structural audit",
    detail:
      active.length +
      " active finding(s), " +
      severe.length +
      " confirmed critical/high; confidence " +
      audit.score.confidence +
      " " +
      audit.score.band +
      "; runtime verification is reported separately",
    durationMs: audit.durationMs,
  };
}

function verificationChecks(verification: StackResult | undefined, error: string | undefined): ScanCheck[] {
  if (verification) {
    return verification.layers
      .filter((layer): layer is StackLayerResult => layer.kind === "typecheck" || layer.kind === "lint")
      .map((layer) => ({
        id: layer.kind,
        label: layer.kind === "typecheck" ? "Typecheck" : "Lint",
        status: layer.status === "PASS" ? "passed" : layer.status === "FAIL" ? "failed" : "skipped",
        summary:
          layer.status === "PASS"
            ? "passed"
            : layer.status === "SKIPPED"
              ? layer.skipReason ?? "not configured"
              : layer.diagnosis?.summary ?? "command failed",
        detail: layer.command ? "command: " + layer.command : undefined,
        durationMs: layer.durationMs,
      }));
  }
  if (!error) return [];
  return ["typecheck", "lint"].map((id) => ({
    id,
    label: id === "typecheck" ? "Typecheck" : "Lint",
    status: "error" as const,
    summary: "verification stack could not run",
    detail: error,
  }));
}

export interface ScanGateOptions {
  failOn?: ScanGateFailOn;
  minScore?: number;
}

/**
 * Evaluate the optional CI gate. Both flags are opt-in; without them a scan
 * keeps its historical behavior and exits 0. A failed or errored check is
 * always a gate failure once a gate is requested, because silently passing a
 * green score over a crashed test run is exactly the failure mode to avoid.
 */
export function evaluateScanGate(result: ScanResult, options: ScanGateOptions): ScanGate {
  const reasons: string[] = [];
  if (options.failOn) {
    const active = (result.audit?.findings ?? []).filter(
      (finding) =>
        finding.lifecycle !== "suppressed" &&
        finding.lifecycle !== "resolved" &&
        // Potential and unproven findings stay visible but do not fail CI; a
        // gate that fails on a guess teaches teams to disable it.
        finding.confirmation !== "potential" &&
        finding.confirmation !== "unproven",
    );
    if (!result.audit) {
      reasons.push(`--fail-on ${options.failOn}: audit evidence is unavailable`);
    } else if (result.audit.score?.scored !== true || (result.audit.coverage?.sourceFiles ?? 0) === 0) {
      // An empty or unauditable tree has no findings to evaluate. Passing here
      // would let a CI gate claim success on a repository it never scored.
      reasons.push(
        `--fail-on ${options.failOn}: no auditable source files, so the gate cannot be evaluated`,
      );
    } else {
      const newOnly = options.failOn === "new";
      const hits = newOnly
        ? active.filter((finding) => finding.lifecycle === "new")
        : active.filter(
            (finding) =>
              options.failOn !== undefined &&
              SEVERITY_ORDER[finding.severity] <= SEVERITY_ORDER[options.failOn as FindingSeverity],
          );
      if (hits.length > 0) {
        const first = hits[0];
        reasons.push(
          newOnly
            ? `${hits.length} new confirmed audit finding(s): ` +
                `${first.severity} ${first.rule} (${first.location.file}${first.location.line ? ":" + first.location.line : ""})`
            : `${hits.length} confirmed active audit finding(s) at or above ${options.failOn}: ` +
                `${first.severity} ${first.rule} (${first.location.file}${first.location.line ? ":" + first.location.line : ""})`,
        );
      }
    }
  }

  if (options.minScore !== undefined) {
    const overall = result.audit?.score?.overall;
    if (
      !result.audit ||
      (result.audit.coverage?.sourceFiles ?? 0) === 0 ||
      result.audit.score?.scored !== true ||
      typeof overall !== "number"
    ) {
      reasons.push(`--min-score ${options.minScore}: no auditable source files, so the score cannot be enforced`);
    } else if (overall < options.minScore) {
      reasons.push(`--min-score ${options.minScore}: structural audit score is ${overall}`);
    }
  }

  if (options.failOn !== undefined || options.minScore !== undefined) {
    // A gate must fail closed. Programmatic callers and older baselines may not
    // carry a check matrix; reconstruct it rather than treating it as empty.
    let checks = result.checks;
    if (!checks) {
      try {
        checks = buildScanChecks(result);
      } catch (error) {
        // A reused or older artifact may not carry the fields the current
        // matrix needs. That is a gate failure, not an exit-4 crash.
        reasons.push(
          "check matrix unavailable: " +
            ((error as Error).message || "the persisted scan does not contain enough data") +
            "; re-run `pitstop scan` without --reuse",
        );
        checks = [];
      }
    }
    const failed = checks.filter((check) => check.status === "failed" || check.status === "error");
    if (failed.length > 0) {
      reasons.push(
        `${failed.length} failed or errored check(s): ` +
          failed.slice(0, 5).map((check) => check.label.toLowerCase()).join(", ") +
          (failed.length > 5 ? ", ..." : ""),
      );
    }
  }

  return {
    ...(options.failOn ? { failOn: options.failOn } : {}),
    ...(options.minScore !== undefined ? { minScore: options.minScore } : {}),
    passed: reasons.length === 0,
    exitCode: reasons.length === 0 ? 0 : 1,
    reasons,
  };
}

export function buildScanChecks(
  result: ScanResult,
  errors: { audit?: string; verification?: string } = {},
): ScanCheck[] {
  const checks: ScanCheck[] = [];
  const dg = result.dependencyGraph;
  checks.push({
    id: "dependency-graph",
    label: "Dependency graph",
    status: dg.status !== "ok" ? baseCheckStatus(dg.status) : dg.circular.length > 0 ? "failed" : "passed",
    summary: dg.status === "ok" ? (dg.circular.length > 0 ? dg.circular.length + " circular import(s)" : "0 circular imports") : dg.note ?? dg.status,
    detail: dg.note,
  });
  checks.push({
    id: "security",
    label: "Security",
    status: result.security.status === "ok" ? findingCheckStatus(result.security.issues) : baseCheckStatus(result.security.status),
    summary:
      result.security.status === "ok"
        ? result.security.issues.length + " issue(s) found"
        : result.security.note ?? result.security.status,
    detail: result.security.note,
  });
  checks.push({
    id: "duplication",
    label: "Duplication",
    status: result.duplication.status === "ok" ? (result.duplication.cloneCount > 0 ? "attention" : "passed") : baseCheckStatus(result.duplication.status),
    summary: result.duplication.status === "ok" ? result.duplication.cloneCount + " clone(s)" : result.duplication.note ?? result.duplication.status,
    detail: result.duplication.note,
  });
  checks.push({
    id: "tests",
    label: "Tests",
    status:
      result.tests.status !== "ok"
        ? baseCheckStatus(result.tests.status)
        : result.tests.failed > 0
          ? "failed"
          : result.tests.total === 0
            ? "attention"
            : "passed",
    summary:
      result.tests.status === "ok"
        ? result.tests.total === 0
          ? "no tests discovered"
          : result.tests.passed + "/" + result.tests.total + " passed"
        : result.tests.note ?? result.tests.status,
    detail: result.tests.note,
    durationMs: result.tests.durationMs,
  });
  checks.push({
    id: "performance",
    label: "Performance",
    status: baseCheckStatus(result.perf.status),
    summary: result.perf.status === "ok" ? "build " + (result.perf.buildTimeMs ?? 0) + "ms" : result.perf.note ?? result.perf.status,
    detail: result.perf.note,
  });
  checks.push({
    id: "accessibility",
    label: "Accessibility",
    status: result.accessibility.status === "ok" ? findingCheckStatus(result.accessibility.issues) : baseCheckStatus(result.accessibility.status),
    summary: result.accessibility.status === "ok" ? result.accessibility.issues.length + " issue(s)" : result.accessibility.note ?? result.accessibility.status,
    detail: result.accessibility.note,
  });
  const runnableTests = result.tests.status === "ok" && result.tests.total > 0;
  const reliabilityUnproven =
    result.reliability.status === "ok" &&
    result.reliability.flakyTests.length === 0 &&
    !runnableTests;
  checks.push({
    id: "reliability",
    label: "Reliability",
    status:
      result.reliability.status !== "ok"
        ? baseCheckStatus(result.reliability.status)
        : result.reliability.flakyTests.length > 0
          ? "failed"
          : result.reliability.raceSmells.length > 0
            ? "attention"
            : reliabilityUnproven
              ? "skipped"
              : "passed",
    summary:
      result.reliability.status === "ok"
        ? reliabilityUnproven
          ? result.tests.status === "ok"
            ? "no runnable test suite; flakiness not established"
            : result.tests.note ?? "tests not run; flakiness not established"
          : result.reliability.flakyTests.length + " flaky, " + result.reliability.raceSmells.length + " race smell(s)"
        : result.reliability.note ?? result.reliability.status,
    detail: result.reliability.note,
  });
  checks.push({
    id: "devex",
    label: "Developer experience",
    status:
      result.devex.status !== "ok"
        ? baseCheckStatus(result.devex.status)
        : result.devex.unusedExports.length > 0 || result.devex.duplicateFunctions.length > 0
          ? "attention"
          : "passed",
    summary:
      result.devex.status === "ok"
        ? result.devex.unusedExports.length + " unused export(s), " + result.devex.duplicateFunctions.length + " duplicate function(s)"
        : result.devex.note ?? result.devex.status,
    detail: result.devex.note,
  });
  const lang = result.languageAnalysis;
  const languageFiles = lang?.support.reduce((total, support) => total + support.files, 0) ?? 0;
  checks.push({
    id: "language",
    label: "Language analysis",
    status: !lang || languageFiles === 0
      ? "skipped"
      : lang.files.some((file) => file.status === "failed")
        ? "attention"
        : lang.files.some((file) => file.status === "parsed" || file.status === "heuristic")
          ? "passed"
          : "skipped",
    summary: !lang
      ? "not run"
      : languageFiles === 0
        ? "no source files detected"
        : languageFiles + " file(s), " + lang.support.length + " language(s) detected",
    detail: lang && languageFiles > 0 ? "Lexical or structural coverage only; see the audit for language-level detail." : undefined,
  });
  if (result.audit) checks.push(auditCheck(result.audit));
  else if (errors.audit) {
    checks.push({ id: "audit", label: "Structural audit", status: "error", summary: "audit failed", detail: errors.audit });
  }
  checks.push(...verificationChecks(result.verification, errors.verification));
  if (result.ledger) {
    const proven = result.ledger.evidence.filter((entry) => entry.doubleCharged).length;
    checks.push({
      id: "ledger",
      label: "Payment ledger",
      status: result.ledger.status === "ok" ? (proven > 0 ? "failed" : "passed") : result.ledger.status === "skipped" ? "skipped" : "error",
      summary: result.ledger.status === "ok" ? proven + " proven double-charge(s)" : result.ledger.status,
      detail: result.ledger.note,
    });
  } else {
    checks.push({ id: "ledger", label: "Payment ledger", status: "not-run", summary: "not requested (--ledger)" });
  }
  return checks;
}

function checkPaint(status: ScanCheckStatus): ChalkInstance {
  if (status === "passed") return chalk.green;
  if (status === "failed" || status === "error") return chalk.red;
  if (status === "attention") return chalk.yellow;
  return chalk.dim;
}

export function renderCheckMatrix(result: ScanResult): string {
  if (!result.checks || result.checks.length === 0) return "";
  const lines: string[] = [];
  for (const check of result.checks) {
    const paint = checkPaint(check.status);
    const icon = check.status === "passed" ? "✔" : check.status === "failed" ? "✖" : check.status === "attention" ? "!" : check.status === "error" ? "!" : "·";
    const summary = check.summary.length > 100 ? check.summary.slice(0, 97) + "..." : check.summary;
    lines.push("  " + paint(icon) + " " + check.label + ": " + paint(check.status) + " — " + summary);
  }
  return lines.join("\n");
}

function mdCell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}

export function renderScanMarkdown(result: ScanResult): string {
  const lines: string[] = [];
  const legacy = computeScore(result);
  const noSource = result.audit?.coverage.sourceFiles === 0;
  const passedChecks = result.checks?.filter((check) => check.status === "passed").length ?? 0;
  const skippedChecks = result.checks?.filter((check) => check.status === "skipped" || check.status === "not-run").length ?? 0;
  const checkContext = result.checks?.length
    ? "; " + passedChecks + "/" + result.checks.length + " checks passed, " + skippedChecks + " skipped/not run"
    : "";
  lines.push("# Pitstop scan report", "");
  lines.push("- Repository: `" + mdCell(result.repo) + "`");
  lines.push("- Generated: " + result.timestamp);
  if (noSource) {
    lines.push("- Scan result: **not scored** — no auditable source files" + checkContext);
  } else {
    const failedVerification =
      result.verification?.layers
        .filter(
          (layer) =>
            (layer.kind === "typecheck" || layer.kind === "lint" || layer.kind === "build") &&
            layer.status === "FAIL",
        )
        .map((layer) => layer.kind) ?? [];
    const verificationNote =
      failedVerification.length > 0 ? "; verification failed: " + failedVerification.join(", ") : "";
    const capNote = legacy.cap
      ? "; capped at " + legacy.cap.value + ": " + legacy.cap.reasons.join(", ")
      : "";
    lines.push(
      "- OpenPitStop Score: **" +
        legacy.score +
        "/100 (" +
        legacy.grade +
        ")**" +
        capNote +
        verificationNote +
        checkContext,
    );
  }
  if (result.audit) {
    const audit = result.audit;
    if (noSource || !audit.score.scored || audit.score.overall === null) {
      lines.push("- Structural audit score: **not scored** — no auditable source files");
    } else {
      lines.push(
        "- Structural audit score: **" +
          audit.score.overall +
          "/100** (" +
          auditGrade(audit.score.overall) +
          "), confidence " +
          audit.score.confidence +
          " " +
          audit.score.band,
      );
    }
    lines.push("- Audit mode: " + audit.mode + "; evidence digest: `" + (audit.contentDigest ?? "not sealed") + "`");
  }
  if (result.checks && result.checks.length > 0) {
    const passed = result.checks.filter((check) => check.status === "passed").length;
    const failed = result.checks.filter((check) => check.status === "failed" || check.status === "error").length;
    const attentionCount = result.checks.filter((check) => check.status === "attention").length;
    const skippedCount = result.checks.filter((check) => check.status === "skipped" || check.status === "not-run").length;
    lines.push("", "## Checks", "", "| Check | Status | Summary |", "| --- | --- | --- |");
    for (const check of result.checks) {
      lines.push("| " + mdCell(check.label) + " | " + check.status + " | " + mdCell(check.summary) + " |");
    }
    lines.push(
      "",
      "**" + passed + " passed, " + failed + " failed or errored, " + attentionCount + " need attention, " + skippedCount + " skipped/not run, " + result.checks.length + " total.**",
      "",
    );
    const attention = result.checks.filter((check) => check.status !== "passed" && check.status !== "skipped" && check.status !== "not-run");
    lines.push("### Needs attention", "");
    if (attention.length === 0) lines.push("None.");
    for (const check of attention) {
      lines.push("- **" + mdCell(check.label) + "** (" + check.status + "): " + mdCell(check.summary));
      if (check.detail) lines.push("  - " + mdCell(check.detail));
    }
    lines.push("", "### Passed", "");
    const passedChecks = result.checks.filter((check) => check.status === "passed");
    if (passedChecks.length === 0) lines.push("None.");
    for (const check of passedChecks) lines.push("- " + mdCell(check.label) + ": " + mdCell(check.summary));
  }
  if (result.gate) {
    lines.push("", "## CI gate", "", result.gate.passed ? "**PASSED**" : "**FAILED**");
    if (result.gate.failOn) lines.push("- Fail on: " + result.gate.failOn + (result.gate.failOn === "new" ? " findings only" : " or above"));
    if (result.gate.minScore !== undefined) lines.push("- Minimum structural audit score: " + result.gate.minScore);
    if (result.gate.reasons.length === 0) lines.push("- No gate violations.");
    for (const reason of result.gate.reasons) lines.push("- " + mdCell(reason));
  }
  if (result.audit) {
    const audit = result.audit;
    const active = audit.findings.filter((finding) => finding.lifecycle !== "suppressed" && finding.lifecycle !== "resolved");
    lines.push("", "## Audit findings", "");
    if (active.length === 0) lines.push("No active findings.");
    else {
      lines.push("| Severity | Rule | Location | Finding | Confirmation |", "| --- | --- | --- | --- | --- |");
      for (const finding of active) {
        const location = finding.location.file + (finding.location.line ? ":" + finding.location.line : "");
        lines.push(
          "| " +
            finding.severity +
            " | `" +
            mdCell(finding.rule) +
            "` | `" +
            mdCell(location) +
            "` | " +
            mdCell(finding.title) +
            " | " +
            finding.confirmation +
            "/" +
            finding.confidence +
            " |",
        );
      }
    }
    lines.push("", "### Coverage and limits", "");
    lines.push("- Whole repository: " + (audit.coverage.wholeRepository ? "yes" : "no — " + (audit.coverage.wholeRepositoryReason ?? "unknown")));
    lines.push("- Files indexed: " + audit.coverage.indexed + "/" + audit.coverage.sourceFiles + "; semantic parses: " + audit.coverage.parsed + "; call graphs: " + audit.coverage.semantic);
    lines.push("- Languages: " + audit.coverage.languages.map((language) => language.displayName + " (" + language.semantic + ", " + language.files + " file(s))").join("; "));
    for (const limitation of audit.coverage.limitations) lines.push("- " + mdCell(limitation));
  }
  if (result.verification) {
    lines.push("", "## Typecheck and lint", "");
    for (const layer of result.verification.layers.filter((entry) => entry.kind === "typecheck" || entry.kind === "lint")) {
      lines.push("- **" + layer.kind + "**: " + layer.status + (layer.command ? " (`" + mdCell(layer.command) + "`)" : "") + (layer.diagnosis ? " — " + mdCell(layer.diagnosis.summary) : ""));
    }
  }
  lines.push("", "---", "", "Generated by OpenPitStop. Static findings are leads, not proof of exploitability.", "");
  return lines.join("\n");
}

export function writeScanMarkdown(repo: string, result: ScanResult, target?: string): string {
  const file = target ? path.resolve(target) : path.join(repo, ".pitstop", "scan-latest.md");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, renderScanMarkdown(result));
  return file;
}
export function renderSecurityFixes(r: ScanResult): string {
  const withFixes = r.security.issues.filter((i) => i.fix);
  if (withFixes.length === 0) return "";
  const lines: string[] = [chalk.bold("\nSecurity fixes (indicated — verify, then apply):")];
  withFixes.forEach((i, idx) => {
    const loc = i.file
      ? ` ${chalk.dim(rel(r.repo, i.file) + (i.line ? `:${i.line}` : ""))}`
      : "";
    const cat = i.category ? ` ${i.category}` : "";
    lines.push(
      `  ${idx + 1}. ${chalk.red(i.severity.toUpperCase())}${cat}${loc} — ${i.description}`,
    );
    lines.push(`     ${chalk.green("fix:")} ${i.fix}`);
  });
  return lines.join("\n");
}

function mergeExit(code: number): void {
  const current = typeof process.exitCode === "number" ? process.exitCode : 0;
  process.exitCode = Math.max(current, code);
}

function parseScanSeverity(value: string): ScanGateFailOn {
  if (value === "critical" || value === "high" || value === "medium" || value === "low" || value === "new") return value;
  throw new Error(`Invalid --fail-on severity "${value}". Use critical, high, medium, low or new.`);
}

function parseMinScore(value: string): number {
  const trimmed = value.trim();
  // Number("1e2") and Number("") are not user-facing scores; accept plain 0-100.
  if (!/^(?:100|\d{1,2})(?:\.\d+)?$/.test(trimmed)) {
    throw new Error(`Invalid --min-score "${value}". Use a number from 0 to 100.`);
  }
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > 100) {
    throw new Error(`Invalid --min-score "${value}". Use a number from 0 to 100.`);
  }
  return parsed;
}

function parseReliabilityRuns(value: string | undefined): number {
  if (value === undefined) return 2;
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid --reliability-runs "${value}". Use a whole number from 1 to 10.`);
  }
  const parsed = Number(trimmed);
  if (parsed < 1 || parsed > 10) {
    throw new Error(`Invalid --reliability-runs "${value}". Use a whole number from 1 to 10.`);
  }
  return parsed;
}

export const scan = new Command("scan")
  .description("Run every analyzer, the deep engineering audit and typecheck/lint, then report pass/fail and the score")
  .argument("[repo]", "path to the repo to scan", ".")
  .option(
    "--ledger",
    "opt-in, invasive: boot the app under a nock sandbox and probe money-moving " +
      "endpoints (charge/capture/payment/transfer/refund/webhook) for missing " +
      "idempotency. Never runs unless --ledger is passed.",
  )
  .option("--json", "print the raw scan result as JSON instead of the boxed report")
  .option("--report <file>", "also write the Markdown report to this path (.pitstop/scan-latest.md is always written)")
  .option(
    "--fail-on <severity>",
    "exit 1 when a confirmed active audit finding is at or above this severity " +
      "(critical, high, medium, low), or when any check failed or errored. " +
      "Use \"new\" to fail only on findings absent from the sealed baseline; without a baseline every active finding is new",
  )
  .option(
    "--min-score <n>",
    "exit 1 when the structural audit score is below n (0-100); fails closed when there is no auditable source",
  )
  .option(
    "--reuse",
    "token-economy: if the working tree is unchanged since the last scan, return the sealed " +
      "baseline after content/option/seal checks instead of re-running analyzers.",
  )
  .option(
    "--reliability-runs <n>",
    "how many sequential times the test suite runs for flaky detection (default 2; " +
      "1 disables flaky detection, >2 costs an extra full suite run each)",
    "2",
  )
  .action(
    async (
      repoArg: string,
      options: {
        ledger?: boolean;
        json?: boolean;
        reliabilityRuns?: string;
        reuse?: boolean;
        report?: string;
        failOn?: string;
        minScore?: string;
      },
    ) => {
      const repo = path.resolve(repoArg);
      let reliabilityRuns: number;
      let failOn: ScanGateFailOn | undefined;
      let minScore: number | undefined;
      try {
        reliabilityRuns = parseReliabilityRuns(options.reliabilityRuns);
        failOn = options.failOn ? parseScanSeverity(options.failOn) : undefined;
        minScore = options.minScore !== undefined ? parseMinScore(options.minScore) : undefined;
      } catch (error: any) {
        console.error(chalk.red(error.message));
        process.exitCode = 2;
        return;
      }
      const gateOptions: ScanGateOptions = { ...(failOn ? { failOn } : {}), ...(minScore !== undefined ? { minScore } : {}) };
      if (!options.json) {
        console.log(
          chalk.cyan(
            `\nScanning ${repo}${options.ledger ? " with --ledger" : ""} ` +
              `(reliability: ${reliabilityRuns} run${reliabilityRuns > 1 ? "s" : ""}) ...\n`,
          ),
        );
      }

      // --reuse: unchanged tree → sealed baseline comes back in zero time.
      if (options.reuse) {
        const reused = reuseScan(repo, { ledger: options.ledger, reliabilityRuns, complete: true });
        if (reused) {
          if (failOn !== undefined || minScore !== undefined) {
            reused.gate = evaluateScanGate(reused, gateOptions);
            // Reuse only refreshes the live proof; it never mints another
            // timestamped history artifact.
            persistScan(repo, reused, { latestOnly: true });
          } else if (reused.gate) {
            // Do not leave a stale gate in scan-latest.json when this invocation
            // intentionally asks for no gate.
            delete reused.gate;
            persistScan(repo, reused, { latestOnly: true });
          }
          const markdown = writeScanMarkdown(repo, reused);
          if (options.report) writeScanMarkdown(repo, reused, options.report);
          if (options.json) {
            console.log(JSON.stringify(reused, null, 2));
          } else {
            console.log(renderBox(reused));
            console.log(renderSecurityFixes(reused));
            console.log(
              chalk.dim(
                `\n[reuse] baseline from ${reused.timestamp} returned — sources unchanged, nothing re-ran.\nMarkdown: ${markdown}\n`,
              ),
            );
          }
          // Distinct codes: 1 gate failed, 2 bad usage, 3 ledger failed.
          // Combined failures take the highest code, never silently overwrite.
          if (reused.gate && !reused.gate.passed) mergeExit(1);
          if (options.ledger && reused.ledger?.status !== "ok") mergeExit(3);
          return;
        }
      }

      const run = async () => {
        const { result, file } = await runScan(repo, {
          ledger: options.ledger,
          reliabilityRuns,
          complete: true,
          ...(failOn !== undefined || minScore !== undefined ? { gate: gateOptions } : {}),
        });
        return { result, file };
      };

      let result: ScanResult;
      let file: string;
      if (options.json) {
        ({ result, file } = await run());
      } else {
        const spin = createSpinner("Running analyzers");
        try {
          ({ result, file } = await run());
          spin.succeed("Scan complete");
        } catch (err: any) {
          spin.fail("Scan failed");
          throw err;
        }
      }

      if (failOn !== undefined || minScore !== undefined) result.gate = evaluateScanGate(result, gateOptions);
      else delete result.gate;
      const markdown = writeScanMarkdown(repo, result);
      if (options.report) writeScanMarkdown(repo, result, options.report);
      if (result.gate && !result.gate.passed) mergeExit(1);
      if (options.ledger && result.ledger?.status !== "ok") mergeExit(3);
      if (options.json) {
        console.log(JSON.stringify(result, null, 2));
        return;
      }

      console.log(renderBox(result));
      console.log(renderSecurityFixes(result));
      console.log(chalk.dim(`\nReports written to ${file}\nMarkdown: ${markdown}\n`));
      // Pure-CLI users get the sticky-loop card too — no agent required.
      await printNextCard(repo);
    },
  );

export function runScan(...args: Parameters<typeof runScanImpl>): ReturnType<typeof runScanImpl> {
  return candidateRun(args[0], () => runScanImpl(...args));
}
