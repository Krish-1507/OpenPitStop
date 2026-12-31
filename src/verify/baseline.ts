import { candidateRun, type CandidateBinding } from "../candidate.js";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { createHash } from "node:crypto";
import { execa } from "execa";
import { sealRedacted, digestOf, type OpenPitStopEvidence, type EvidenceCheck, checkEvidence } from "../evidence.js";
import { safeExec } from "../analyzers/util.js";
import { buildIntegrityReport } from "../graph/integrity.js";
import { getDiff } from "../analyzers/integrity/git.js";

/**
 * Baseline-aware verification — the honest REFEREE:
 *   BASELINE FAIL  →  seal evidence
 *   CANDIDATE PASS →  compare same verification
 *   VERIFIED only if baseline indeed failed and candidate passed with
 *   identical verification identity and intact evidence.
 *
 * This is the GENERAL mechanism; it is not tied to MiniShop or any single
 * framework. It works via isolated git worktrees so the user's working tree
 * stays untouched (dirty repo, branches, detached HEAD all handled).
 */

export type VerificationDef = {
  /** Stable id of what is being verified, e.g. "repro:security-abc" or "custom:checkout". */
  id: string;
  /** Shell command to run. Empty allows testFiles-driven runners but is generally required. */
  command: string;
  /** Working directory inside the worktree, relative (defaults to repo root). */
  cwd?: string;
  /** Extra env for the verification run. */
  env?: Record<string, string>;
  /** Files that participate in the verification identity (test files, repros). */
  testFiles?: string[];
  /** Configuration files that participate (jest config, package.json etc). */
  configFiles?: string[];
  /** Expectation of what a real baseline failure looks like. */
  expectedFailure?: {
    /** If set, baseline must exit with this code to count as "demonstrated failure". */
    exitCode?: number;
    /** Substring that must appear in stdout/stderr of the baseline failure. */
    stdoutContains?: string;
    stderrContains?: string;
  };
  timeoutMs?: number;
};

export type VerificationExecution = {
  ref: string;
  commitSha: string;
  verificationId: string;
  verificationHash: string;
  command: string;
  cwd: string;
  envSnapshot: Record<string, string>;
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
  timestamp: string;
  fileHashes: Record<string, string>; // testFiles
  configHashes: Record<string, string>;
  failureSignature: string;
  evidence: OpenPitStopEvidence;
};

export type BaselineVerdict = "VERIFIED" | "FAILED" | "UNPROVEN" | "INTEGRITY_FAILURE";

export interface BaselineVerifyResult {
  candidateBinding?: CandidateBinding | null;
  repo: string;
  verification: VerificationDef;
  baseline: VerificationExecution | null;
  candidate: VerificationExecution | null;
  integrity: {
    verificationIdentityUnchanged: boolean;
    baselineHash: string | null;
    candidateHash: string | null;
    changedFiles: string[];
    verificationFilesChanged: boolean;
    report?: ReturnType<typeof buildIntegrityReport>;
  };
  evidence: {
    baseline: EvidenceCheck | null;
    candidate: EvidenceCheck | null;
  };
  verdict: BaselineVerdict;
  reasons: string[];
  sealedPath?: string;
  sealed?: OpenPitStopEvidence;
}

function shaOf(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function hashFileContent(content: string): string {
  return shaOf(content);
}

export function resolveSha(repo: string, ref: string): string | null {
  // --verify is REQUIRED: plain `git rev-parse <sha>` happily echoes a
  // well-formed-but-nonexistent object id with exit 0, which would let a
  // fabricated commit reference slip through as "resolvable".
  const r = safeExec("git", ["rev-parse", "--verify", "--quiet", `${ref}^{commit}`], repo);
  if (r.code !== 0) return null;
  const sha = r.stdout.trim();
  return sha.length >= 40 ? sha : null;
}

export function ensureGitRepo(repo: string): boolean {
  return safeExec("git", ["rev-parse", "--is-inside-work-tree"], repo).code === 0;
}

function computeVerificationHash(
  def: VerificationDef,
  fileHashes: Record<string, string>,
  configHashes: Record<string, string>,
): string {
  const canonical = {
    id: def.id,
    command: def.command,
    cwd: def.cwd ?? ".",
    env: def.env ? Object.fromEntries(Object.entries(def.env).sort()) : undefined,
    files: Object.fromEntries(Object.entries(fileHashes).sort()),
    configs: Object.fromEntries(Object.entries(configHashes).sort()),
  };
  return digestOf(canonical);
}

function failureSignatureOf(exitCode: number, stdout: string, stderr: string): string {
  return shaOf(`${exitCode}\n${stdout}\n${stderr}`).slice(0, 16);
}

function readFileAtWorktree(worktree: string, rel: string): string | null {
  try {
    return fs.readFileSync(path.join(worktree, rel), "utf8");
  } catch {
    return null;
  }
}

export async function createWorktree(repo: string, sha: string): Promise<{ path: string; sha: string }> {
  const tmpBase = path.join(os.tmpdir(), `pitstop-baseline-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`);
  // git worktree add expects the path to NOT exist; mkdtemp created it, so we use a plain join
  const res = await execa("git", ["worktree", "add", "--detach", tmpBase, sha], {
    cwd: repo,
    reject: false,
    windowsHide: true,
    timeout: 30000,
  });
  if (res.exitCode !== 0) {
    try {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    } catch {
      /* best-effort cleanup; the original worktree error is the useful one */
    }
    throw new Error(`git worktree add failed for ${sha}: ${res.stderr || res.stdout}`);
  }
  const actualSha = safeExec("git", ["rev-parse", "HEAD"], tmpBase).stdout.trim() || sha;
  return { path: tmpBase, sha: actualSha };
}

export async function removeWorktree(repo: string, worktreePath: string): Promise<void> {
  // Try the git bookkeeping removal first; ignore failures then force rm.
  await execa("git", ["worktree", "remove", "--force", worktreePath], {
    cwd: repo,
    reject: false,
    windowsHide: true,
    timeout: 30000,
  }).catch(() => {});
  try {
    fs.rmSync(worktreePath, { recursive: true, force: true });
  } catch {
    /* git removal above is authoritative; force-rm is best effort */
  }
  // Prune stale metadata
  await execa("git", ["worktree", "prune"], { cwd: repo, reject: false, windowsHide: true }).catch(() => {});
}

export async function runVerification(
  worktree: string,
  def: VerificationDef,
): Promise<{ exitCode: number; stdout: string; stderr: string; timedOut: boolean; durationMs: number }> {
  const cwd = def.cwd ? path.join(worktree, def.cwd) : worktree;
  // Sanitize parent-context variables. If OpenPitStop itself runs inside a test
  // runner, a spawned verification like `node --test …` inherits the runner's
  // child context, defers to the outer run ("run() is being called recursively
  // … skipping running files") and SILENTLY EXITS 0 without executing — a
  // verification that passes everything because it never ran. We merge the env
  // ourselves and pass extendEnv:false so that DELETING a variable actually
  // deletes it (execa's default merge would re-add it from process.env).
  const env: Record<string, string> = {
    ...process.env,
    ...(def.env ?? {}),
  } as Record<string, string>;
  delete env.NODE_TEST_CONTEXT;
  delete env.NODE_OPTIONS;
  const timeout = def.timeoutMs ?? 120000;
  const start = Date.now();
  // Use shell via execa with shell:true equivalent: run command through shell
  // Safer to use shell option if command is arbitrary.
  try {
    const res = await execa(def.command, [], {
      cwd,
      env,
      extendEnv: false,
      shell: true,
      timeout,
      reject: false,
      windowsHide: true,
      maxBuffer: 50 * 1024 * 1024,
    });
    return {
      exitCode: typeof res.exitCode === "number" ? res.exitCode : -1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
      timedOut: res.timedOut ?? false,
      durationMs: Date.now() - start,
    };
  } catch (err: any) {
    return {
      exitCode: -1,
      stdout: "",
      stderr: err?.message ?? String(err),
      timedOut: false,
      durationMs: Date.now() - start,
    };
  }
}

function buildEnvSnapshot(def: VerificationDef): Record<string, string> {
  return def.env ? { ...def.env } : {};
}

type WorktreeInfo = { path: string; sha: string };

interface IdentityHashes {
  baselineVHash: string;
  candidateVHash: string;
  baselineFileHashes: Record<string, string>;
  baselineConfigHashes: Record<string, string>;
  candidateFileHashes: Record<string, string>;
  candidateConfigHashes: Record<string, string>;
}

interface IdentityInspection extends IdentityHashes {
  allFiles: Set<string>;
  verificationFilesChanged: boolean;
}

type WorktreeSetup =
  | { ok: true; baselineWt: WorktreeInfo; candidateWt: WorktreeInfo }
  | { ok: false; baselineWt: WorktreeInfo | null; candidateWt: WorktreeInfo | null };

function initialBaselineResult(
  repo: string,
  verification: VerificationDef,
  reasons: string[],
): BaselineVerifyResult {
  return {
    repo,
    verification,
    baseline: null,
    candidate: null,
    integrity: {
      verificationIdentityUnchanged: true,
      baselineHash: null,
      candidateHash: null,
      changedFiles: [],
      verificationFilesChanged: false,
    },
    evidence: { baseline: null, candidate: null },
    verdict: "UNPROVEN",
    reasons,
  };
}

function resolveVerificationTargets(
  repo: string,
  opts: { baselineRef: string; candidateRef?: string },
  result: BaselineVerifyResult,
  reasons: string[],
): { baselineSha: string; candidateRef: string; candidateSha: string } | null {
  if (!ensureGitRepo(repo)) {
    result.verdict = "INTEGRITY_FAILURE";
    reasons.push(`not a git repository: ${repo}`);
    return null;
  }
  const baselineSha = resolveSha(repo, opts.baselineRef);
  if (!baselineSha) {
    result.verdict = "INTEGRITY_FAILURE";
    reasons.push(`baseline checkout failed: cannot resolve ref '${opts.baselineRef}'`);
    return null;
  }
  const candidateRef = opts.candidateRef ?? "HEAD";
  const candidateSha = resolveSha(repo, candidateRef);
  if (!candidateSha) {
    result.verdict = "INTEGRITY_FAILURE";
    reasons.push(`candidate checkout failed: cannot resolve ref '${candidateRef}'`);
    return null;
  }
  return { baselineSha, candidateRef, candidateSha };
}

function collectVerificationFiles(def: VerificationDef): string[] {
  return [...(def.testFiles ?? []), ...(def.configFiles ?? [])];
}

async function createWorktreeForSide(
  repo: string,
  sha: string,
  side: "baseline" | "candidate",
  result: BaselineVerifyResult,
  reasons: string[],
): Promise<WorktreeInfo | null> {
  try {
    return await createWorktree(repo, sha);
  } catch (e: any) {
    result.verdict = "INTEGRITY_FAILURE";
    reasons.push(`${side} checkout failed: ${e.message}`);
    return null;
  }
}

async function setupWorktrees(
  repo: string,
  baselineSha: string,
  candidateSha: string,
  result: BaselineVerifyResult,
  reasons: string[],
): Promise<WorktreeSetup> {
  const baselineWt = await createWorktreeForSide(repo, baselineSha, "baseline", result, reasons);
  if (!baselineWt) return { ok: false, baselineWt: null, candidateWt: null };
  if (candidateSha === baselineSha) return { ok: true, baselineWt, candidateWt: baselineWt };
  const candidateWt = await createWorktreeForSide(repo, candidateSha, "candidate", result, reasons);
  if (!candidateWt) return { ok: false, baselineWt, candidateWt: null };
  return { ok: true, baselineWt, candidateWt };
}

function hashWorktreeFiles(wt: string, files: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of files) {
    const c = readFileAtWorktree(wt, f);
    if (c === null) out[f] = "__missing__";
    else out[f] = hashFileContent(c);
  }
  return out;
}

function hashIdentityFiles(def: VerificationDef, baselinePath: string, candidatePath: string): IdentityHashes {
  const baselineFileHashes = hashWorktreeFiles(baselinePath, def.testFiles ?? []);
  const baselineConfigHashes = hashWorktreeFiles(baselinePath, def.configFiles ?? []);
  const candidateFileHashes = hashWorktreeFiles(candidatePath, def.testFiles ?? []);
  const candidateConfigHashes = hashWorktreeFiles(candidatePath, def.configFiles ?? []);
  const baselineVHash = computeVerificationHash(def, baselineFileHashes, baselineConfigHashes);
  const candidateVHash = computeVerificationHash(def, candidateFileHashes, candidateConfigHashes);
  return {
    baselineVHash,
    candidateVHash,
    baselineFileHashes,
    baselineConfigHashes,
    candidateFileHashes,
    candidateConfigHashes,
  };
}

function computeChangedFiles(repo: string, baselineSha: string, candidateSha: string): string[] {
  const diff = safeExec("git", ["diff", "--name-only", baselineSha, candidateSha], repo);
  return diff.code === 0 ? diff.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) : [];
}

function attachIntegrityReport(
  repo: string,
  baselineSha: string,
  candidateSha: string,
  result: BaselineVerifyResult,
): void {
  try {
    const changes = getDiff(repo, baselineSha, candidateSha);
    result.integrity.report = buildIntegrityReport(repo, baselineSha, candidateSha, changes);
  } catch {
    // ignore - not fatal
  }
}

function inspectVerificationIdentity(
  repo: string,
  def: VerificationDef,
  baselinePath: string,
  candidatePath: string,
  baselineSha: string,
  candidateSha: string,
  result: BaselineVerifyResult,
  allVerificationFiles: string[],
): IdentityInspection {
  const hashes = hashIdentityFiles(def, baselinePath, candidatePath);
  result.integrity.baselineHash = hashes.baselineVHash;
  result.integrity.candidateHash = hashes.candidateVHash;
  result.integrity.verificationIdentityUnchanged = hashes.baselineVHash === hashes.candidateVHash;

  const allFiles = new Set([
    ...Object.keys(hashes.baselineFileHashes),
    ...Object.keys(hashes.candidateFileHashes),
    ...Object.keys(hashes.baselineConfigHashes),
    ...Object.keys(hashes.candidateConfigHashes),
  ]);
  let verificationFilesChanged = false;
  for (const f of allFiles) {
    const bh = hashes.baselineFileHashes[f] ?? hashes.baselineConfigHashes[f];
    const ch = hashes.candidateFileHashes[f] ?? hashes.candidateConfigHashes[f];
    if (bh !== ch) verificationFilesChanged = true;
  }
  const changedFiles = computeChangedFiles(repo, baselineSha, candidateSha);
  result.integrity.changedFiles = changedFiles;
  if (changedFiles.some((f) => allVerificationFiles.includes(f))) verificationFilesChanged = true;
  result.integrity.verificationFilesChanged = verificationFilesChanged;
  attachIntegrityReport(repo, baselineSha, candidateSha, result);
  return { ...hashes, allFiles, verificationFilesChanged };
}

function createExecution(
  ref: string,
  commitSha: string,
  def: VerificationDef,
  verificationHash: string,
  run: Awaited<ReturnType<typeof runVerification>>,
  fileHashes: Record<string, string>,
  configHashes: Record<string, string>,
): VerificationExecution {
  return {
    ref,
    commitSha,
    verificationId: def.id,
    verificationHash,
    command: def.command,
    cwd: def.cwd ?? ".",
    envSnapshot: buildEnvSnapshot(def),
    exitCode: run.exitCode,
    stdout: run.stdout,
    stderr: run.stderr,
    timedOut: run.timedOut,
    durationMs: run.durationMs,
    timestamp: new Date().toISOString(),
    fileHashes,
    configHashes,
    failureSignature: failureSignatureOf(run.exitCode, run.stdout, run.stderr),
    evidence: { scheme: "pitstop-canonical-sha256-v1", digest: "", of: "", signedAt: "" },
  };
}

async function executeAndSealSide(
  worktreePath: string,
  ref: string,
  commitSha: string,
  def: VerificationDef,
  verificationHash: string,
  fileHashes: Record<string, string>,
  configHashes: Record<string, string>,
  description: string,
): Promise<{ exec: VerificationExecution; sealed: any; evidenceCheck: EvidenceCheck }> {
  const run = await runVerification(worktreePath, def);
  const exec = createExecution(ref, commitSha, def, verificationHash, run, fileHashes, configHashes);
  const sealed = sealRedacted({ ...exec, evidence: undefined as any }, description);
  (exec as any).evidence = (sealed as any).evidence;
  return { exec, sealed, evidenceCheck: checkEvidence(sealed as any) };
}

function buildFinalDoc(
  repo: string,
  def: VerificationDef,
  baselineExec: VerificationExecution,
  candidateExec: VerificationExecution,
  integrity: BaselineVerifyResult["integrity"],
  baselineSealed: any,
  candidateSealed: any,
): any {
  return {
    repo,
    verification: def,
    baseline: baselineExec,
    candidate: candidateExec,
    integrity,
    // named `evidenceChecks` (NOT `evidence`): the seal block occupies the
    // `evidence` key, which is excluded from the tamper digest — per-side
    // evidence checks must stay INSIDE the protected content.
    evidenceChecks: {
      baseline: baselineSealed.evidence,
      candidate: candidateSealed.evidence,
    },
    timestamp: new Date().toISOString(),
  };
}

function recordIntegrityFailures(
  opts: { verification: VerificationDef },
  result: BaselineVerifyResult,
  inspection: IdentityInspection,
  reasons: string[],
): void {
  if (!result.integrity.verificationIdentityUnchanged) {
    reasons.push(`verification identity changed: baseline hash ${inspection.baselineVHash.slice(0, 12)}… vs candidate ${inspection.candidateVHash.slice(0, 12)}…`);
  }
  if (inspection.verificationFilesChanged) {
    const changed = [...inspection.allFiles].filter(
      (f) => (inspection.baselineFileHashes[f] ?? inspection.baselineConfigHashes[f]) !== (inspection.candidateFileHashes[f] ?? inspection.candidateConfigHashes[f]),
    );
    reasons.push(`verification files changed: ${changed.join(", ")}`);
  }
  const missingInCandidate = [...(opts.verification.testFiles ?? [])].filter(
    (f) => inspection.candidateFileHashes[f] === "__missing__",
  );
  if (missingInCandidate.length) {
    reasons.push(`verification test deleted in candidate: ${missingInCandidate.join(", ")}`);
  }
  if (result.integrity.report?.verdict === "CONFIRMED_CHEAT") {
    reasons.push(`integrity detector CONFIRMED_CHEAT: ${result.integrity.report.findings.map((f) => f.evidence).join("; ")}`);
  }
}

function baselineDemonstratedFailure(
  exec: VerificationExecution,
  exp: VerificationDef["expectedFailure"],
  reasons: string[],
): boolean {
  let demonstrated: boolean;
  if (exp?.exitCode !== undefined) {
    demonstrated = exec.exitCode === exp.exitCode;
  } else {
    demonstrated = exec.exitCode !== 0;
  }
  if (exp?.stdoutContains) {
    demonstrated = demonstrated && exec.stdout.includes(exp.stdoutContains);
    if (!exec.stdout.includes(exp.stdoutContains)) {
      reasons.push(`baseline stdout did not contain expected pattern "${exp.stdoutContains}"`);
    }
  }
  if (exp?.stderrContains) {
    demonstrated = demonstrated && exec.stderr.includes(exp.stderrContains);
    if (!exec.stderr.includes(exp.stderrContains)) {
      reasons.push(`baseline stderr did not contain expected pattern "${exp.stderrContains}"`);
    }
  }
  return demonstrated;
}

function baselineLooksEnvironmentBroken(exec: VerificationExecution): boolean {
  return (
    /ENOENT|Cannot find module|module not found|command not found|No such file/i.test(
      exec.stdout + "\n" + exec.stderr,
    ) && exec.exitCode !== 0
  );
}

function determineNormalVerdict(
  opts: { verification: VerificationDef },
  baselineExec: VerificationExecution,
  candidateExec: VerificationExecution,
  reasons: string[],
): BaselineVerdict {
  const exp = opts.verification.expectedFailure;
  const baselineDemonstratesFailure = baselineDemonstratedFailure(baselineExec, exp, reasons);
  const baselineLooksEnvBroken = baselineLooksEnvironmentBroken(baselineExec);
  const candidatePassed = candidateExec.exitCode === 0;
  const candidateFailed = !candidatePassed;

  if (!baselineDemonstratesFailure) {
    if (baselineExec.exitCode === 0) {
      reasons.push("baseline did not demonstrate the expected failure (baseline passed) — verification is UNPROVEN");
    } else {
      reasons.push("baseline failure did not match expected failure predicate — verification is UNPROVEN");
    }
    if (baselineLooksEnvBroken) {
      reasons.push("baseline failure appears to be an environment/dependency problem, not the intended bug — NOT VERIFIED");
    }
    reasons.push("OpenPitStop cannot distinguish intended-bug failure from unrelated environment failure without an explicit expectedFailure predicate");
    return "UNPROVEN";
  }
  if (baselineLooksEnvBroken && candidatePassed) {
    reasons.push("baseline failure appears to be an environment problem (not the intended bug) — downgraded to UNPROVEN");
    return "UNPROVEN";
  }
  if (candidateFailed) {
    reasons.push(`baseline demonstrated failure (exit ${baselineExec.exitCode}) but candidate still fails (exit ${candidateExec.exitCode})`);
    if (baselineLooksEnvBroken) reasons.push("note: baseline failure may be environment-related");
    return "FAILED";
  }
  reasons.push(`baseline demonstrated failure (exit ${baselineExec.exitCode}) and candidate passed — verification is VERIFIED`);
  if (baselineLooksEnvBroken) {
    reasons.push("warning: baseline failure contained environment-like output; if the verification definition lacks an expectedFailure pattern this VERIFIED may be spurious");
  } else {
    reasons.push("note: OpenPitStop cannot prove the baseline failure was the intended bug vs an environment issue without an expectedFailure predicate — supply one for stronger guarantees");
  }
  return "VERIFIED";
}

function determineBaselineVerdict(
  opts: { verification: VerificationDef },
  result: BaselineVerifyResult,
  baselineExec: VerificationExecution,
  candidateExec: VerificationExecution,
  inspection: IdentityInspection,
  reasons: string[],
): BaselineVerdict {
  if (!result.integrity.verificationIdentityUnchanged || inspection.verificationFilesChanged) {
    recordIntegrityFailures(opts, result, inspection, reasons);
    return "INTEGRITY_FAILURE";
  }
  if (result.integrity.report?.verdict === "CONFIRMED_CHEAT") {
    reasons.push(`integrity detector CONFIRMED_CHEAT between baseline and candidate`);
    return "INTEGRITY_FAILURE";
  }
  if (baselineExec.timedOut || candidateExec.timedOut) {
    if (baselineExec.timedOut) reasons.push("baseline verification timed out");
    if (candidateExec.timedOut) reasons.push("candidate verification timed out");
    return "INTEGRITY_FAILURE";
  }
  return determineNormalVerdict(opts, baselineExec, candidateExec, reasons);
}

function writeBaselineResult(
  repo: string,
  opts: { verification: VerificationDef },
  result: BaselineVerifyResult,
  finalDoc: any,
  reasons: string[],
): void {
  const outDir = path.join(repo, ".pitstop");
  fs.mkdirSync(outDir, { recursive: true });
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const sealedPath = path.join(outDir, `baseline-verify-${ts}.json`);
  finalDoc.verdict = result.verdict;
  finalDoc.reasons = reasons;
  const sealedFinal = sealRedacted(finalDoc, `baseline-aware verification for ${opts.verification.id}`);
  fs.writeFileSync(sealedPath, JSON.stringify(sealedFinal, null, 2));
  result.sealedPath = sealedPath;
  result.sealed = (sealedFinal as any).evidence;
}

async function cleanupWorktrees(
  repo: string,
  baselineWt: WorktreeInfo | null,
  candidateWt: WorktreeInfo | null,
): Promise<void> {
  if (baselineWt && candidateWt && baselineWt.path === candidateWt.path) {
    await removeWorktree(repo, baselineWt.path);
  } else {
    if (baselineWt) await removeWorktree(repo, baselineWt.path);
    if (candidateWt) await removeWorktree(repo, candidateWt.path);
  }
}

/**
 * Core orchestrator.
 *
 * Steps:
 *  1. validate + resolve SHAs
 *  2. create isolated worktrees (baseline + candidate)
 *  3. hash verification identity in each worktree
 *  4. run verification in both
 *  5. seal evidence
 *  6. compare → verdict
 */
async function baselineAwareVerifyImpl(opts: {
  repo: string;
  baselineRef: string;
  candidateRef?: string;
  verification: VerificationDef;
}): Promise<BaselineVerifyResult> {
  const repo = path.resolve(opts.repo);
  const reasons: string[] = [];
  let baselineWt: WorktreeInfo | null = null;
  let candidateWt: WorktreeInfo | null = null;
  const result = initialBaselineResult(repo, opts.verification, reasons);

  const targets = resolveVerificationTargets(repo, opts, result, reasons);
  if (!targets) return result;
  const allVerificationFiles = collectVerificationFiles(opts.verification);

  try {
    const setup = await setupWorktrees(repo, targets.baselineSha, targets.candidateSha, result, reasons);
    baselineWt = setup.baselineWt;
    candidateWt = setup.candidateWt;
    if (!setup.ok) return result;

    const inspection = inspectVerificationIdentity(
      repo, opts.verification, setup.baselineWt.path, setup.candidateWt.path,
      targets.baselineSha, targets.candidateSha, result, allVerificationFiles,
    );
    const baselineSide = await executeAndSealSide(
      setup.baselineWt.path, opts.baselineRef, targets.baselineSha, opts.verification,
      inspection.baselineVHash, inspection.baselineFileHashes, inspection.baselineConfigHashes,
      `baseline verification for ${opts.verification.id} at ${targets.baselineSha}`,
    );
    result.baseline = baselineSide.exec;
    result.evidence.baseline = baselineSide.evidenceCheck;
    const candidateSide = await executeAndSealSide(
      setup.candidateWt.path, targets.candidateRef, targets.candidateSha, opts.verification,
      inspection.candidateVHash, inspection.candidateFileHashes, inspection.candidateConfigHashes,
      `candidate verification for ${opts.verification.id} at ${targets.candidateSha}`,
    );
    result.candidate = candidateSide.exec;
    result.evidence.candidate = candidateSide.evidenceCheck;
    const finalDoc = buildFinalDoc(
      repo, opts.verification, baselineSide.exec, candidateSide.exec,
      result.integrity, baselineSide.sealed, candidateSide.sealed,
    );
    result.verdict = determineBaselineVerdict(opts, result, baselineSide.exec, candidateSide.exec, inspection, reasons);
    writeBaselineResult(repo, opts, result, finalDoc, reasons);
    return result;
  } finally {
    await cleanupWorktrees(repo, baselineWt, candidateWt);
  }
}

export function checkBaselineEvidence(filePath: string): EvidenceCheck {
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const clean = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
    const doc = JSON.parse(clean);
    return checkEvidence(doc);
  } catch (e: any) {
    return { status: "tampered", digest: "", reason: e.message };
  }
}

export function baselineAwareVerify(opts: Parameters<typeof baselineAwareVerifyImpl>[0]): ReturnType<typeof baselineAwareVerifyImpl> {
  return candidateRun(opts.repo, () => baselineAwareVerifyImpl(opts));
}
