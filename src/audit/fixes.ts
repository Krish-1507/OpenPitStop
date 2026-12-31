import fs from "node:fs";
import path from "node:path";
import { checkEvidence, sealRedacted } from "../evidence.js";
import { samePath } from "../pathCompare.js";
import { safeExec, safeExecAsync } from "../analyzers/util.js";
import { buildUnderstanding } from "../understand/index.js";
import { redact, shortHash } from "./text.js";
import { contentDigestValid } from "./integrity.js";
import { runAudit } from "./run.js";
import type { AuditReport } from "./types.js";

/**
 * audit/fixes.ts — the approval-based improvement workflow.
 *
 * Planning is read-only. Applying requires an explicit --yes, an intact sealed
 * plan, a git repository, and a separate worktree. The original working tree
 * is never edited and nothing is committed. Verification is best-effort and
 * every failure is reported instead of being hidden.
 */

export interface PlannedPatch {
  findingId: string;
  rule: string;
  file: string;
  startLine: number;
  endLine: number;
  before: string;
  after: string;
  summary: string;
}

export interface AuditFixPlan {
  schemaVersion: 1;
  planId: string;
  repo: string;
  auditGeneratedAt: string;
  createdAt: string;
  patches: PlannedPatch[];
  evidence?: { scheme: string; digest: string; of: string; signedAt: string };
}

export interface VerificationStep {
  name: string;
  command: string;
  status: "passed" | "failed" | "skipped";
  code: number;
  durationMs: number;
  output: string;
}

export interface FixApplyResult {
  status: "verified" | "applied" | "failed" | "blocked";
  planId: string;
  worktree?: string;
  applied: { findingId: string; file: string }[];
  skipped: { findingId: string; file: string; reason: string }[];
  verification: VerificationStep[];
  beforeScore?: number;
  afterScore?: number;
  resolvedFingerprints: string[];
  regressions: { file: string; title: string; severity: string }[];
  note: string;
}

export function createFixPlan(repo: string, report: AuditReport): { plan: AuditFixPlan; file: string } {
  if (checkEvidence(report).status !== "verified") {
    throw new Error("Refusing to plan fixes from a report whose evidence seal is not verified.");
  }
  if (report.contentDigest !== undefined && !contentDigestValid(report)) {
    throw new Error("Refusing to plan fixes from a report whose nested content digest is invalid.");
  }
  const patches: PlannedPatch[] = report.findings
    .filter((finding) => finding.patch && finding.lifecycle !== "suppressed" && finding.lifecycle !== "resolved")
    .map((finding) => ({
      findingId: finding.id,
      rule: finding.rule,
      file: finding.patch?.file ?? finding.location.file,
      startLine: finding.patch?.startLine ?? finding.location.line,
      endLine: finding.patch?.endLine ?? finding.location.endLine,
      before: finding.patch?.before ?? "",
      after: finding.patch?.after ?? "",
      summary: finding.suggestion.summary,
    }))
    .sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.startLine - b.startLine));
  const plan: AuditFixPlan = {
    schemaVersion: 1,
    planId: "plan-" + shortHash(report.repo + "|" + report.generatedAt + "|" + JSON.stringify(patches)),
    repo: report.repo,
    auditGeneratedAt: report.generatedAt,
    createdAt: new Date().toISOString(),
    patches,
  };
  const sealed = sealRedacted(plan, "pitstop audit fix plan for " + repo);
  const file = path.join(repo, ".pitstop", "audit-fix-plan.json");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(sealed, null, 2) + "\n");
  return { plan: sealed, file };
}

interface ReauditResult {
  afterScore?: number;
  beforeScore?: number;
  resolvedFingerprints: string[];
  regressions: FixApplyResult["regressions"];
  note: string;
  reAuditFailed: boolean;
}

type WorktreeSetup =
  | { ok: true; worktree: string; verification: string[] }
  | { ok: false; result: FixApplyResult };

function preflightBlocked(
  repo: string,
  plan: AuditFixPlan,
  options: { confirmed: boolean },
): FixApplyResult | null {
  if (!options.confirmed) {
    return blocked(plan, "Applying a fix plan changes files. Re-run with --yes after reviewing the plan.");
  }
  if (!samePath(plan.repo, repo)) {
    return blocked(plan, "The plan was produced for " + plan.repo + ", not " + repo + ".");
  }
  if (plan.patches.length === 0) {
    return blocked(plan, "The plan contains no patches.");
  }
  return null;
}

function prepareWorktree(repo: string, plan: AuditFixPlan): WorktreeSetup {
  const root = safeExec("git", ["-C", repo, "rev-parse", "--show-toplevel"], repo, 10000);
  if (root.code !== 0) {
    return {
      ok: false,
      result: blocked(plan, "Git could not confirm a repository root (not a repository, or git is unavailable); an isolated worktree cannot be created."),
    };
  }
  const top = root.stdout.trim();
  if (!samePath(top, repo)) {
    return { ok: false, result: blocked(plan, "Run the fix workflow from the repository root (" + top + ").") };
  }

  const verification = verificationPlan(repo);
  const worktree = path.join(repo, ".pitstop", "audit-worktrees", plan.planId.replace(/[^a-z0-9-]/gi, "").slice(0, 24));
  fs.mkdirSync(path.dirname(worktree), { recursive: true });
  if (fs.existsSync(worktree)) {
    return {
      ok: false,
      result: blocked(plan, "The worktree for this plan already exists at " + worktree + ". Remove it or regenerate the plan."),
    };
  }
  const add = safeExec("git", ["-C", repo, "worktree", "add", "--detach", worktree, "HEAD"], repo, 60000);
  if (add.code !== 0) {
    return { ok: false, result: blocked(plan, "git worktree add failed: " + (add.stderr || add.stdout).slice(0, 800)) };
  }
  return { ok: true, worktree, verification };
}

function groupPatchesByFile(patches: PlannedPatch[]): Map<string, PlannedPatch[]> {
  const byFile = new Map<string, PlannedPatch[]>();
  for (const patch of patches) {
    const list = byFile.get(patch.file) ?? [];
    list.push(patch);
    byFile.set(patch.file, list);
  }
  return byFile;
}

function skipPatches(
  skipped: FixApplyResult["skipped"],
  patches: PlannedPatch[],
  file: string,
  reason: string,
): void {
  for (const patch of patches) skipped.push({ findingId: patch.findingId, file, reason });
}

function readPatchTarget(
  worktree: string,
  realWorktree: string,
  file: string,
): { absolute: string; content: string } | { reason: string } {
  if (!safeRelative(file)) return { reason: "Path escapes the repository." };
  const normalized = file.replace(/\\/g, "/").toLowerCase();
  if (
    normalized === ".git" ||
    normalized.startsWith(".git/") ||
    normalized === ".pitstop" ||
    normalized.startsWith(".pitstop/")
  ) {
    return { reason: "Path targets protected repository state." };
  }
  const absolute = path.join(worktree, file);
  if (!fs.existsSync(absolute)) return { reason: "File is not present at HEAD." };
  if (!fs.statSync(absolute).isFile()) return { reason: "Path is not a regular file." };
  const realTarget = fs.realpathSync(absolute);
  if (realTarget !== realWorktree && !realTarget.startsWith(realWorktree + path.sep)) {
    return { reason: "Path resolves outside the isolated worktree." };
  }
  const content = fs.readFileSync(absolute, "utf8");
  if (content.includes("\0")) return { reason: "File appears to be binary." };
  return { absolute, content };
}

function applyFileGroup(
  worktree: string,
  realWorktree: string,
  file: string,
  patches: PlannedPatch[],
): { applied: FixApplyResult["applied"]; skipped: FixApplyResult["skipped"] } {
  const applied: FixApplyResult["applied"] = [];
  const skipped: FixApplyResult["skipped"] = [];
  const target = readPatchTarget(worktree, realWorktree, file);
  if ("reason" in target) {
    skipPatches(skipped, patches, file, target.reason);
    return { applied, skipped };
  }
  let content = target.content;
  let fileApplied = 0;
  const ordered = [...patches].sort((a, b) => b.startLine - a.startLine);
  for (const patch of ordered) {
    const result = applyPatchToContent(content, patch);
    if (!result.ok) {
      skipped.push({ findingId: patch.findingId, file, reason: result.reason });
      continue;
    }
    content = result.content;
    fileApplied += 1;
    applied.push({ findingId: patch.findingId, file });
  }
  if (fileApplied > 0) fs.writeFileSync(target.absolute, content);
  return { applied, skipped };
}

function applyPlanPatches(
  worktree: string,
  plan: AuditFixPlan,
): { applied: FixApplyResult["applied"]; skipped: FixApplyResult["skipped"] } {
  const applied: FixApplyResult["applied"] = [];
  const skipped: FixApplyResult["skipped"] = [];
  const byFile = groupPatchesByFile(plan.patches);
  const realWorktree = fs.realpathSync(worktree);
  for (const [file, patches] of byFile) {
    const result = applyFileGroup(worktree, realWorktree, file, patches);
    applied.push(...result.applied);
    skipped.push(...result.skipped);
  }
  return { applied, skipped };
}

function noPatchesApplied(
  repo: string,
  plan: AuditFixPlan,
  worktree: string,
  applied: FixApplyResult["applied"],
  skipped: FixApplyResult["skipped"],
): FixApplyResult {
  const cleanup = safeExec("git", ["-C", repo, "worktree", "remove", "--force", worktree], repo, 30000);
  return {
    status: "blocked",
    planId: plan.planId,
    ...(cleanup.code === 0 ? {} : { worktree }),
    applied,
    skipped,
    verification: [],
    resolvedFingerprints: [],
    regressions: [],
    note:
      "No patch matched the checked-out lines; nothing was applied and verification was not run." +
      (cleanup.code === 0 ? " The empty worktree was removed." : " The empty worktree could not be removed automatically."),
  };
}

function skippedVerification(command: string): VerificationStep {
  return {
    name: command,
    command,
    status: "skipped",
    code: -1,
    durationMs: 0,
    output:
      "Not run: the isolated worktree has no installed node_modules (it is gitignored) and linking the source tree copy failed. Verification was not run rather than reported as a failure.",
  };
}

async function runVerificationSteps(
  verification: string[],
  repo: string,
  worktree: string,
  dependenciesLinked: boolean,
  timeoutMs: number,
): Promise<VerificationStep[]> {
  const steps: VerificationStep[] = [];
  for (const command of verification) {
    if (!dependenciesLinked && /^(npm|npx|pnpm|yarn|bun)\b/.test(command) && fs.existsSync(path.join(repo, "package.json"))) {
      steps.push(skippedVerification(command));
      continue;
    }
    steps.push(await runVerification(command, worktree, timeoutMs));
  }
  return steps;
}

function copyAuditConfig(repo: string, worktree: string): void {
  // The isolated worktree has tracked source only. Carry over local audit
  // configuration so the re-audit uses the same suppressions and boundaries,
  // rather than reporting previously suppressed findings as regressions.
  for (const name of ["audit-suppress.json", "architecture.json"]) {
    const from = path.join(repo, ".pitstop", name);
    if (!fs.existsSync(from)) continue;
    const to = path.join(worktree, ".pitstop", name);
    fs.mkdirSync(path.dirname(to), { recursive: true });
    fs.copyFileSync(from, to);
  }
}

function hasCompleteBaseline(repo: string, baseline: AuditReport | undefined): boolean {
  if (
    baseline === undefined ||
    baseline.schemaVersion !== 1 ||
    baseline.mode !== "deep"
  ) {
    return false;
  }
  if (typeof baseline.repo !== "string" || !samePath(baseline.repo, repo)) return false;
  if (!Array.isArray(baseline.findings) || baseline.coverage === undefined) return false;
  if (baseline.coverage.wholeRepository !== true) return false;
  return Array.isArray(baseline.coverage.categoriesNotMeasured) && baseline.coverage.categoriesNotMeasured.length === 0;
}

function activeFingerprints(findings: AuditReport["findings"]): Set<string> {
  return new Set(
    findings
      .filter((finding) => finding.lifecycle !== "suppressed")
      .map((finding) => finding.fingerprint),
  );
}

function compareWithBaseline(
  baseline: AuditReport,
  afterFindings: AuditReport["findings"],
): { resolvedFingerprints: string[]; regressions: FixApplyResult["regressions"] } {
  const beforeFingerprints = activeFingerprints(baseline.findings);
  const afterActive = afterFindings.filter((finding) => finding.lifecycle !== "suppressed");
  const afterFingerprints = new Set(afterActive.map((finding) => finding.fingerprint));
  return {
    resolvedFingerprints: [...beforeFingerprints].filter((fingerprint) => !afterFingerprints.has(fingerprint)),
    regressions: afterActive
      .filter((finding) => !beforeFingerprints.has(finding.fingerprint))
      .slice(0, 20)
      .map((finding) => ({ file: finding.location.file, title: finding.title, severity: finding.severity })),
  };
}

function completeAfterAudit(after: Awaited<ReturnType<typeof runAudit>>): boolean {
  return (
    after.report.coverage.wholeRepository === true &&
    Array.isArray(after.report.coverage.categoriesNotMeasured) &&
    after.report.coverage.categoriesNotMeasured.length === 0
  );
}

async function reauditWorktree(repo: string, worktree: string): Promise<ReauditResult> {
  copyAuditConfig(repo, worktree);
  const baseline = readBaseline(repo);
  const baselineComplete = hasCompleteBaseline(repo, baseline);
  const result: ReauditResult = {
    resolvedFingerprints: [],
    regressions: [],
    note: "",
    reAuditFailed: false,
  };
  try {
    const after = await runAudit(worktree, {
      mode: "deep",
      scope: [],
      useCache: false,
      persist: false,
    });
    if (after.report.score.scored && after.report.score.overall !== null) result.afterScore = after.report.score.overall;
    const afterComplete = completeAfterAudit(after);
    if (baseline && baselineComplete && afterComplete) {
      const comparison = compareWithBaseline(baseline, after.report.findings);
      result.resolvedFingerprints = comparison.resolvedFingerprints;
      // Any new fingerprint is a regression, including low severity: a patch can
      // shift structure and introduce a new finding even when the headline score
      // rises. The list is capped for display, but its non-emptiness still fails
      // verification.
      result.regressions = comparison.regressions;
      if (baseline.score.scored && baseline.score.overall !== null) result.beforeScore = baseline.score.overall;
      result.note = "Re-audit completed on the worktree and compared with the complete sealed baseline.";
    } else if (!afterComplete) {
      result.note =
        "Re-audit completed on the worktree, but the re-audit was not a complete all-category view " +
        "(file budget, finding budget or an unavailable analyzer); resolved/regression comparison was skipped.";
    } else {
      result.note =
        "Re-audit completed on the worktree, but no comparable complete sealed all-category baseline " +
        "(same deep mode) was available; resolved/regression comparison was skipped rather than inferred " +
        "from an incomplete or differently scoped run.";
    }
  } catch (error) {
    result.reAuditFailed = true;
    result.note = "Patches were applied but the re-audit failed: " + (error as Error).message;
  }
  return result;
}

function appliedStatus(
  appliedCount: number,
  steps: VerificationStep[],
  reaudit: ReauditResult,
): FixApplyResult["status"] {
  if (appliedCount === 0) return "blocked";
  const failedVerification = steps.some((step) => step.status === "failed");
  if (failedVerification || reaudit.reAuditFailed || reaudit.regressions.length > 0) return "failed";
  return steps.some((step) => step.status === "passed") ? "verified" : "applied";
}

function cleanupSuffix(cleanupError: string | null, keepWorktree: boolean | undefined): string {
  if (cleanupError) return " The isolated worktree could not be removed automatically: " + cleanupError;
  if (keepWorktree) return " The isolated worktree was kept because --keep-worktree was passed.";
  return " The isolated worktree was removed.";
}

function buildAppliedResult(
  plan: AuditFixPlan,
  options: { keepWorktree?: boolean },
  worktree: string,
  applied: FixApplyResult["applied"],
  skipped: FixApplyResult["skipped"],
  steps: VerificationStep[],
  reaudit: ReauditResult,
  cleanupError: string | null,
): FixApplyResult {
  const baseNote = reaudit.note || "No verification command ran; review the diff manually.";
  return {
    status: appliedStatus(applied.length, steps, reaudit),
    planId: plan.planId,
    ...(options.keepWorktree ? { worktree } : {}),
    applied,
    skipped,
    verification: steps,
    ...(reaudit.afterScore !== undefined ? { afterScore: reaudit.afterScore } : {}),
    ...(reaudit.beforeScore !== undefined ? { beforeScore: reaudit.beforeScore } : {}),
    resolvedFingerprints: reaudit.resolvedFingerprints,
    regressions: reaudit.regressions,
    note: baseNote + cleanupSuffix(cleanupError, options.keepWorktree),
  };
}

export async function applyFixPlan(
  repo: string,
  planFile: string,
  options: { confirmed: boolean; timeoutMs?: number; keepWorktree?: boolean },
): Promise<FixApplyResult> {
  const planPath = path.resolve(repo, planFile);
  const plan = readPlan(planPath);
  const preflight = preflightBlocked(repo, plan, options);
  if (preflight) return preflight;
  const setup = prepareWorktree(repo, plan);
  if (!setup.ok) return setup.result;
  const { worktree, verification } = setup;

  // A git worktree has tracked source only; node_modules and .venv are
  // gitignored. Link node_modules when the source tree has it so verification
  // runs against the same dependencies instead of failing with ENOENT.
  const dependenciesLinked = linkNodeModules(repo, worktree);

  try {
    const { applied, skipped } = applyPlanPatches(worktree, plan);
    if (applied.length === 0) return noPatchesApplied(repo, plan, worktree, applied, skipped);
    const steps = await runVerificationSteps(
      verification,
      repo,
      worktree,
      dependenciesLinked,
      options.timeoutMs ?? 180000,
    );
    const reaudit = await reauditWorktree(repo, worktree);
    const cleanupError = options.keepWorktree ? null : removeWorktree(repo, worktree);
    return buildAppliedResult(plan, options, worktree, applied, skipped, steps, reaudit, cleanupError);
  } finally {
    // The isolated worktree is never allowed to accumulate: it is removed on
    // success, failure and thrown errors unless --keep-worktree was explicit.
    if (!options.keepWorktree) removeWorktree(repo, worktree);
  }
}

function readPlan(file: string): AuditFixPlan {
  if (!fs.existsSync(file)) throw new Error("Fix plan not found: " + file);
  let parsed: AuditFixPlan;
  try {
    parsed = JSON.parse(fs.readFileSync(file, "utf8")) as AuditFixPlan;
  } catch {
    throw new Error("Fix plan is not valid JSON; refusing to apply.");
  }
  if (
    !parsed ||
    typeof parsed !== "object" ||
    parsed.schemaVersion !== 1 ||
    !Array.isArray(parsed.patches) ||
    typeof parsed.planId !== "string" ||
    typeof parsed.repo !== "string"
  ) {
    throw new Error("Unsupported fix plan format.");
  }
  const validPatch = (patch: unknown): boolean => {
    if (!patch || typeof patch !== "object") return false;
    const candidate = patch as Partial<AuditFixPlan["patches"][number]>;
    return (
      typeof candidate.findingId === "string" &&
      typeof candidate.file === "string" &&
      Number.isInteger(candidate.startLine) &&
      Number.isInteger(candidate.endLine) &&
      typeof candidate.before === "string" &&
      typeof candidate.after === "string"
    );
  };
  if (!parsed.patches.every(validPatch)) {
    throw new Error("Unsupported fix plan format: a patch entry is invalid.");
  }
  const check = checkEvidence(parsed);
  if (check.status !== "verified") {
    throw new Error("Fix plan failed its evidence check (" + check.status + "); refusing to apply.");
  }
  return parsed;
}

function readBaseline(repo: string): AuditReport | undefined {
  const file = path.join(repo, ".pitstop", "audit-latest.json");
  if (!fs.existsSync(file)) return undefined;
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as AuditReport;
    if (checkEvidence(parsed).status !== "verified") return undefined;
    if (parsed.contentDigest !== undefined && !contentDigestValid(parsed)) return undefined;
    return parsed;
  } catch {
    return undefined;
  }
}

function verificationPlan(repo: string): string[] {
  try {
    const understanding = buildUnderstanding(repo);
    const commands = [
      understanding.verificationCommands.test,
      understanding.verificationCommands.typecheck,
      understanding.verificationCommands.lint,
      understanding.verificationCommands.build,
    ].filter((command): command is string => Boolean(command));
    const allowed = /^(npm|npx|pnpm|yarn|bun|node|pytest|python|python3|make|cargo|go|dotnet|mvn|gradle)\b/;
    return [...new Set(commands.filter((command) => allowed.test(command)))].slice(0, 4);
  } catch {
    return [];
  }
}

async function runVerification(command: string, cwd: string, timeoutMs: number): Promise<VerificationStep> {
  const started = Date.now();
  const parts = splitCommand(command);
  if (!parts || parts.length === 0) {
    return {
      name: command,
      command,
      status: "skipped",
      code: -1,
      durationMs: 0,
      output: "Empty command or an unterminated quote; nothing was run.",
    };
  }
  const executable = parts[0];
  const bin = path.join(cwd, "node_modules", ".bin");
  const env = {
    ...process.env,
    PATH: bin + path.delimiter + (process.env.PATH ?? ""),
    Path: bin + path.delimiter + (process.env.Path ?? process.env.PATH ?? ""),
  };
  const result = await safeExecAsync(executable, parts.slice(1), cwd, timeoutMs, env);
  const output = redact((result.stdout + "\n" + result.stderr).trim().slice(-4000));
  return {
    name: command,
    command,
    status: result.code === 0 ? "passed" : "failed",
    code: result.code,
    durationMs: Date.now() - started,
    output,
  };
}

/** Apply one line-checked patch. Exported for the regression test only. */
export function applyPatchToContent(content: string, patch: PlannedPatch): { ok: true; content: string } | { ok: false; reason: string } {
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const lines = content.split(/\r?\n/);
  if (patch.startLine < 1 || patch.endLine < patch.startLine || patch.endLine > lines.length) {
    return { ok: false, reason: "Patch range is outside the file (" + lines.length + " lines)." };
  }
  const current = lines.slice(patch.startLine - 1, patch.endLine).join("\n");
  if (current !== patch.before) {
    return { ok: false, reason: "Line content changed since the audit; patch not applied." };
  }
  const replacement = patch.after === "" ? [] : patch.after.split(/\r?\n/);
  lines.splice(patch.startLine - 1, patch.endLine - patch.startLine + 1, ...replacement);
  return { ok: true, content: lines.join(eol) };
}

function linkNodeModules(repo: string, worktree: string): boolean {
  const source = path.join(repo, "node_modules");
  const target = path.join(worktree, "node_modules");
  if (!fs.existsSync(source)) return false;
  if (fs.existsSync(target)) return true;
  try {
    fs.symlinkSync(source, target, process.platform === "win32" ? "junction" : "dir");
    return true;
  } catch {
    return false;
  }
}

function removeWorktree(repo: string, worktree: string): string | null {
  if (!fs.existsSync(worktree)) return null;
  // Remove only the dependency link we created. `git worktree remove --force`
  // must never recurse through a junction into the source node_modules.
  const linked = path.join(worktree, "node_modules");
  try {
    const stat = fs.lstatSync(linked);
    if (stat.isSymbolicLink()) {
      if (process.platform === "win32") fs.rmdirSync(linked);
      else fs.unlinkSync(linked);
    }
  } catch (error) {
    // Missing is fine. A link we cannot unlink is not: git --force must not be
    // allowed to recurse through it into the source dependencies.
    if (fs.existsSync(linked)) {
      return "could not unlink worktree dependencies: " + (error as Error).message;
    }
  }
  const result = safeExec("git", ["-C", repo, "worktree", "remove", "--force", worktree], repo, 30000);
  return result.code === 0 ? null : (result.stderr || result.stdout).trim().slice(0, 500) || "git worktree remove failed";
}

interface CommandState {
  current: string;
  quote: "'" | "\"" | null;
}

function stepQuoted(text: string, index: number, state: CommandState): number {
  const char = text[index]!;
  if (char === state.quote) {
    state.quote = null;
    return index;
  }
  if (char === "\\" && state.quote === "\"" && /["\\]/.test(text[index + 1] ?? "")) {
    state.current += text[index + 1] ?? "";
    return index + 1;
  }
  state.current += char;
  return index;
}

function stepUnquoted(text: string, index: number, state: CommandState, args: string[]): number {
  const char = text[index]!;
  if (char === "'" || char === "\"") {
    state.quote = char;
    return index;
  }
  if (char === "\\") {
    const following = text[index + 1] ?? "";
    // Escapes are only meaningful for whitespace and quotes; keep Windows
    // paths such as C:\temp intact.
    if (following && /[\s"'\\]/.test(following)) {
      state.current += following;
      return index + 1;
    }
    state.current += char;
    return index;
  }
  if (/\s/.test(char)) {
    if (state.current) {
      args.push(state.current);
      state.current = "";
    }
    return index;
  }
  state.current += char;
  return index;
}

/** Split a command without a shell; quoted arguments stay one argv entry. */
export function splitCommand(command: string): string[] | null {
  const args: string[] = [];
  const text = command.trim();
  const state: CommandState = { current: "", quote: null };
  for (let index = 0; index < text.length; index++) {
    index = state.quote ? stepQuoted(text, index, state) : stepUnquoted(text, index, state, args);
  }
  if (state.quote) return null;
  if (state.current) args.push(state.current);
  return args;
}

function safeRelative(file: string): boolean {
  if (!file || file.includes("\0") || path.isAbsolute(file)) return false;
  const normalized = file.replace(/\\/g, "/");
  return !normalized.split("/").includes("..");
}

function blocked(plan: AuditFixPlan, note: string): FixApplyResult {
  return {
    status: "blocked",
    planId: plan.planId,
    applied: [],
    skipped: plan.patches.map((patch) => ({ findingId: patch.findingId, file: patch.file, reason: note })),
    verification: [],
    resolvedFingerprints: [],
    regressions: [],
    note,
  };
}
