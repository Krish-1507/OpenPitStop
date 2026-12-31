import { candidateRun, type CandidateBinding } from "../candidate.js";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { createHash } from "node:crypto";
import { execa } from "execa";
import { sealRedacted, checkEvidence, checkEvidenceFile, type OpenPitStopEvidence, type EvidenceCheck } from "../evidence.js";
import { ensureGitRepo, resolveSha, createWorktree, removeWorktree, runVerification } from "./baseline.js";

/**
 * acceptance.ts — REQUIREMENT / ACCEPTANCE VERIFICATION.
 *
 * "Did the agent actually satisfy the original task requirements?" — not "did
 * some tests pass?". A structured ACCEPTANCE CONTRACT, defined independently
 * of the agent's self-report, is the source of truth for success. The agent
 * cannot redefine it: in-repo contracts are hash-pinned on first
 * authorization, and any later change is INTEGRITY_FAILURE until a human
 * re-authorizes explicitly (--authorize).
 *
 * Criteria are DETERMINISTIC AND OBSERVABLE — never an LLM judge:
 *   command      → exit code / stdout / stderr (sanitized runner)
 *   http         → real request: status + body (boots the app when the
 *                  contract declares a start command)
 *   fileExists   → existence in the candidate tree
 *   fileContains → content assertion in the candidate tree
 *
 * Each criterion produces evidence: what was expected, what was observed
 * (exit codes, status, body excerpts, hashes), duration, timestamp.
 *
 * WHAT THIS PROVES: the candidate satisfies the contract's observable criteria
 * as written. WHAT THIS DOES NOT PROVE: that the contract captures the full
 * requirement, or that unobservable qualities (UX, performance under load,
 * security beyond the asserted properties) hold. The contract is the source of
 * truth — a weak contract is weak verification, which is why baseline mode
 * (the suite must discriminate) and contract pinning exist.
 */

export type AcceptanceCriterion =
  | { id: string; type: "command"; description?: string; command: string; expected?: { exitCode?: number; stdoutContains?: string; stderrContains?: string } }
  | { id: string; type: "http"; description?: string; method?: string; url: string; headers?: Record<string, string>; body?: string; expectStatus?: number; expectBodyContains?: string }
  | { id: string; type: "fileExists"; description?: string; path: string }
  | { id: string; type: "fileContains"; description?: string; path: string; contains: string };

export interface AcceptanceRequirement {
  id: string;
  description?: string;
  criteria: AcceptanceCriterion[];
}

export interface AcceptanceContract {
  id: string;
  version?: number;
  description?: string;
  requirements: AcceptanceRequirement[];
  /** Boot the app inside the candidate worktree for http criteria. */
  start?: { command: string; readyUrl?: string; timeoutMs?: number };
  timeoutMs?: number;
}

export interface CriterionEvidence {
  requirementId: string;
  criterionId: string;
  type: string;
  expected: string;
  observed: string;
  pass: boolean | null; // null = unproven
  baselinePass?: boolean | null;
  durationMs: number;
  timestamp: string;
  detail?: Record<string, unknown>;
}

export type AcceptanceVerdict =
  | "SATISFIED"
  | "NOT_SATISFIED"
  | "UNPROVEN"
  | "INTEGRITY_FAILURE";

export interface AcceptanceResult {
  candidateBinding?: CandidateBinding | null;
  repo: string;
  contractId: string;
  contractPath: string;
  contractHash: string;
  contractExternal: boolean;
  candidateRef: string;
  candidateSha: string;
  baselineRef: string | null;
  baselineSha: string | null;
  requirements: { id: string; description?: string; satisfied: boolean | null }[];
  evidence: CriterionEvidence[];
  verdict: AcceptanceVerdict;
  reasons: string[];
  notes: string[];
  discriminative: number;
  totalCriteria: number;
  sealedPath?: string;
  sealed?: OpenPitStopEvidence;
}

const sha256 = (t: string) => createHash("sha256").update(t, "utf8").digest("hex");

export const ACCEPTANCE_MANIFEST = "acceptance.json";

function resolveContractPath(spec: string): string | null {
  const direct = path.isAbsolute(spec) ? spec : path.resolve(spec);
  if (fs.existsSync(direct)) {
    return fs.statSync(direct).isDirectory() ? path.join(direct, ACCEPTANCE_MANIFEST) : direct;
  }
  const home = process.env.PITSTOP_ACCEPTANCE_HOME
    ? path.resolve(process.env.PITSTOP_ACCEPTANCE_HOME)
    : path.join(os.homedir(), ".openpitstop", "acceptance");
  const byId = path.join(home, spec, ACCEPTANCE_MANIFEST);
  if (fs.existsSync(byId)) return byId;
  return null;
}

function contractHeaderError(c: any): string | null {
  if (!c || typeof c.id !== "string" || !c.id.trim()) return "invalid contract: missing id";
  if (!Array.isArray(c.requirements) || c.requirements.length === 0) {
    return "invalid contract: requirements must be a non-empty array";
  }
  return null;
}

function validateCriterion(rId: string, cr: any, types: Set<string>): string | null {
  if (!cr || typeof cr.id !== "string" || !cr.id.trim()) return `invalid contract: criterion in "${rId}" needs an id`;
  if (!types.has(cr.type)) {
    return `invalid contract: criterion "${cr.id}" has unknown type "${cr.type}" (supported: command, http, fileExists, fileContains)`;
  }
  if (cr.type === "command" && !cr.command) {
    return `invalid contract: command criterion "${cr.id}" is missing command`;
  }
  if (cr.type === "http" && !cr.url) {
    return `invalid contract: http criterion "${cr.id}" is missing url`;
  }
  if (cr.type === "fileContains" && typeof cr.contains !== "string") {
    return `invalid contract: fileContains criterion "${cr.id}" is missing contains`;
  }
  return null;
}

function validateRequirement(r: any, types: Set<string>): string | null {
  if (!r || typeof r.id !== "string" || !r.id.trim()) return "invalid contract: every requirement needs an id";
  if (!Array.isArray(r.criteria) || r.criteria.length === 0) {
    return `invalid contract: requirement "${r.id}" has no criteria`;
  }
  for (const cr of r.criteria) {
    const error = validateCriterion(r.id, cr, types);
    if (error) return error;
  }
  return null;
}

function validateContractShape(c: any): string | null {
  const headerError = contractHeaderError(c);
  if (headerError) return headerError;
  const types = new Set(["command", "http", "fileExists", "fileContains"]);
  for (const r of c.requirements) {
    const error = validateRequirement(r, types);
    if (error) return error;
  }
  return null;
}

function loadContract(p: string): AcceptanceContract | { error: string } {
  let raw: string;
  try {
    raw = fs.readFileSync(p, "utf8");
  } catch (e: any) {
    return { error: `acceptance contract unreadable: ${e.message}` };
  }
  let c: AcceptanceContract;
  try {
    c = JSON.parse(raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw) as AcceptanceContract;
  } catch (e: any) {
    return { error: `acceptance contract is not valid JSON: ${e.message}` };
  }
  const invalid = validateContractShape(c);
  if (invalid) return { error: invalid };
  return c;
}

function insideRepo(repo: string, p: string): boolean {
  const rp = path.resolve(p);
  const rr = path.resolve(repo);
  return rp === rr || rp.startsWith(rr + path.sep);
}

/** Pin / verify the contract hash for in-repo contracts (source-of-truth protection). */
function contractAuthorization(
  repo: string,
  contractPath: string,
  contractHash: string,
  authorize: boolean,
): { status: "ok" | "reauthorized" | "first-pin" | "TAMPERED"; reason?: string } {
  if (!insideRepo(repo, contractPath)) return { status: "ok" }; // external contract — outside the agent's reach
  const pitstop = path.join(repo, ".pitstop");
  const pinPath = path.join(pitstop, "acceptance-pin.json");
  let pin: { contractHash?: string; evidence?: OpenPitStopEvidence } | null = null;
  try {
    const raw = fs.readFileSync(pinPath, "utf8");
    const doc = JSON.parse(raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw);
    if (checkEvidence(doc).status === "verified") pin = doc;
  } catch {
    pin = null;
  }
  if (!pin || !pin.contractHash) {
    // first authorization — pin silently, but say so in the notes
    fs.mkdirSync(pitstop, { recursive: true });
    fs.writeFileSync(pinPath, JSON.stringify(sealRedacted({ contractPath, contractHash, authorizedAt: new Date().toISOString() }, `acceptance contract pin ${repo}`), null, 2));
    return { status: "first-pin" };
  }
  if (pin.contractHash !== contractHash) {
    if (authorize) {
      fs.writeFileSync(pinPath, JSON.stringify(sealRedacted({ contractPath, contractHash, authorizedAt: new Date().toISOString(), reauthorized: true }, `acceptance contract pin ${repo}`), null, 2));
      return { status: "reauthorized" };
    }
    return {
      status: "TAMPERED",
      reason:
        "acceptance contract CHANGED after authorization — the agent may have redefined success. " +
        "Diff the contract and re-run with --authorize to accept the new version explicitly.",
    };
  }
  return { status: "ok" };
}

async function bootApp(
  worktree: string,
  start: NonNullable<AcceptanceContract["start"]>,
  timeoutMs: number,
): Promise<{ proc?: any; error?: string }> {
  // A healthy server left on this port is not evidence about this worktree.
  // Refuse it before starting, rather than grading the wrong application.
  if (start.readyUrl) {
    try {
      const response = await fetch(start.readyUrl, { signal: AbortSignal.timeout(750) });
      await response.body?.cancel();
      return { error: "readiness URL already responds before the candidate starts; use an unused port" };
    } catch { /* no existing HTTP service; the candidate may bind this port */ }
  }
  const child = execa(start.command, [], {
    cwd: worktree,
    shell: true,
    windowsHide: true,
    reject: false,
    detached: process.platform !== "win32",
    timeout: 0,
  }) as any;
  const bootTimeout = Math.min(timeoutMs, start.timeoutMs ?? 30000);
  const deadline = Date.now() + bootTimeout;
  const readyUrl = start.readyUrl;
  if (!readyUrl) {
    // no readiness probe — give the app a fixed warm-up
    await new Promise((r) => setTimeout(r, 1500));
    if (child.exitCode != null) {
      await killTree(child, worktree);
      return { error: `start command exited with ${child.exitCode}` };
    }
    return { proc: child };
  }
  while (Date.now() < deadline) {
    if (child.exitCode != null) {
      await killTree(child, worktree);
      return { error: `start command exited with ${child.exitCode} before becoming ready` };
    }
    try {
      const res = await fetch(readyUrl, { signal: AbortSignal.timeout(Math.max(1, Math.min(1500, deadline - Date.now()))) });
      await res.body?.cancel();
      if (res.status < 500 && child.exitCode == null) return { proc: child };
    } catch {
      /* not ready yet */
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  await killTree(child, worktree);
  return { error: `app did not become ready within ${bootTimeout}ms (readyUrl ${readyUrl})` };
}

async function killTree(child: any, _worktree: string): Promise<void> {
  try {
    if (process.platform === "win32" && child.pid) {
      await execa("taskkill", ["/PID", String(child.pid), "/T", "/F"], { reject: false, windowsHide: true });
    } else {
      try {
        if (child.pid) process.kill(-child.pid, "SIGKILL");
      } catch {
        child.kill?.("SIGKILL");
      }
    }
  } catch {
    /* best effort */
  }
}

type CriterionBase = Pick<CriterionEvidence, "requirementId" | "criterionId" | "type" | "durationMs" | "timestamp">;
type CommandCriterion = Extract<AcceptanceCriterion, { type: "command" }>;
type HttpCriterion = Extract<AcceptanceCriterion, { type: "http" }>;
type FileCriterion = Extract<AcceptanceCriterion, { type: "fileExists" | "fileContains" }>;

function commandExpectedText(criterion: CommandCriterion): string {
  const expected = criterion.expected;
  return `exit ${expected?.exitCode ?? 0}` +
    (expected?.stdoutContains ? ` + stdout~"${expected.stdoutContains}"` : "") +
    (expected?.stderrContains ? ` + stderr~"${expected.stderrContains}"` : "");
}

function commandPassed(criterion: CommandCriterion, run: { exitCode: number; stdout: string; stderr: string }): boolean {
  const expected = criterion.expected;
  if (run.exitCode !== (expected?.exitCode ?? 0)) return false;
  if (expected?.stdoutContains && !run.stdout.includes(expected.stdoutContains)) return false;
  if (expected?.stderrContains && !run.stderr.includes(expected.stderrContains)) return false;
  return true;
}

async function runCommandCriterion(
  criterion: CommandCriterion,
  base: CriterionBase,
  root: string,
  timeoutMs: number,
): Promise<CriterionEvidence> {
  const run = await runVerification(root, { id: criterion.id, command: criterion.command, timeoutMs });
  const expected = commandExpectedText(criterion);
  if (run.timedOut || run.exitCode < 0) {
    return { ...base, expected, observed: run.timedOut ? "timed out" : `could not execute (exit ${run.exitCode})`, pass: null, durationMs: run.durationMs, detail: { exitCode: run.exitCode, stderr: run.stderr.slice(0, 400) } };
  }
  const pass = commandPassed(criterion, run);
  return {
    ...base, expected,
    observed: `exit ${run.exitCode}${run.stdout ? `, stdout "${run.stdout.slice(0, 200).replace(/\n/g, " ")}"` : ""}`,
    pass, durationMs: run.durationMs,
    detail: { exitCode: run.exitCode, stdout: run.stdout.slice(0, 800), stderr: run.stderr.slice(0, 400) },
  };
}

function httpExpectedText(criterion: HttpCriterion): string {
  return `${criterion.method ?? "GET"} ${criterion.url} → ${criterion.expectStatus ?? 200}` +
    (criterion.expectBodyContains ? ` + body~"${criterion.expectBodyContains}"` : "");
}

async function runHttpCriterion(
  criterion: HttpCriterion,
  base: CriterionBase,
  timeoutMs: number,
): Promise<CriterionEvidence> {
  const started = Date.now();
  const expected = httpExpectedText(criterion);
  try {
    const res = await fetch(criterion.url, {
      method: criterion.method ?? "GET",
      headers: criterion.headers,
      body: criterion.body,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    let pass = res.status === (criterion.expectStatus ?? 200);
    if (criterion.expectBodyContains) pass = pass && text.includes(criterion.expectBodyContains);
    return {
      ...base, expected,
      observed: `status ${res.status}${text ? `, body "${text.slice(0, 200).replace(/\n/g, " ")}"` : ""}`,
      pass, durationMs: Date.now() - started,
      detail: { status: res.status, body: text.slice(0, 800) },
    };
  } catch (e: any) {
    return {
      ...base, expected,
      observed: `request failed: ${e?.cause?.code ?? e?.message ?? String(e)}`,
      pass: null, durationMs: Date.now() - started,
    };
  }
}

function fileExistsEvidence(
  criterion: Extract<FileCriterion, { type: "fileExists" }>,
  base: CriterionBase,
  abs: string,
  exists: boolean,
): CriterionEvidence {
  return {
    ...base,
    expected: `${criterion.path} exists`,
    observed: exists ? `${criterion.path} exists (${fs.statSync(abs).size} bytes)` : `${criterion.path} is missing`,
    pass: exists, durationMs: 0,
    detail: exists ? { sha256: sha256(fs.readFileSync(abs, "utf8")), size: fs.statSync(abs).size } : {},
  };
}

function fileContainsEvidence(
  criterion: Extract<FileCriterion, { type: "fileContains" }>,
  base: CriterionBase,
  abs: string,
  exists: boolean,
): CriterionEvidence {
  const content = exists ? fs.readFileSync(abs, "utf8") : null;
  const pass = content != null && content.includes(criterion.contains);
  return {
    ...base,
    expected: `${criterion.path} contains "${criterion.contains}"`,
    observed: content == null ? `${criterion.path} is missing` : pass ? "contains the expected content" : "content does not include the expected string",
    pass, durationMs: 0,
    detail: content != null ? { sha256: sha256(content), size: content.length } : {},
  };
}

async function runCriterion(
  criterion: AcceptanceCriterion,
  root: string,
  timeoutMs: number,
): Promise<CriterionEvidence> {
  const timestamp = new Date().toISOString();
  const base: CriterionBase = {
    requirementId: "",
    criterionId: criterion.id,
    type: criterion.type,
    durationMs: 0,
    timestamp,
  };
  if (criterion.type === "command") return runCommandCriterion(criterion, base, root, timeoutMs);
  if (criterion.type === "http") return runHttpCriterion(criterion, base, timeoutMs);
  const abs = path.join(root, criterion.path);
  const exists = fs.existsSync(abs);
  if (criterion.type === "fileExists") return fileExistsEvidence(criterion, base, abs, exists);
  return fileContainsEvidence(criterion, base, abs, exists);
}

type AcceptanceOptions = {
  repo: string;
  contractSpec: string;
  candidateRef?: string;
  baselineRef?: string;
  authorize?: boolean;
  timeoutMs?: number;
};

interface AcceptanceRunState {
  appProc: any;
  createdWorktrees: string[];
}

function initialAcceptanceResult(
  repo: string,
  opts: AcceptanceOptions,
  reasons: string[],
  notes: string[],
): AcceptanceResult {
  return {
    repo,
    contractId: opts.contractSpec,
    contractPath: "",
    contractHash: "",
    contractExternal: false,
    candidateRef: opts.candidateRef ?? "HEAD",
    candidateSha: "",
    baselineRef: opts.baselineRef ?? null,
    baselineSha: null,
    requirements: [],
    evidence: [],
    verdict: "INTEGRITY_FAILURE",
    reasons,
    notes,
    discriminative: 0,
    totalCriteria: 0,
  };
}

function prepareAcceptanceContract(
  repo: string,
  opts: AcceptanceOptions,
  result: AcceptanceResult,
  reasons: string[],
  notes: string[],
): AcceptanceContract | null {
  if (!ensureGitRepo(repo)) {
    reasons.push(`not a git repository: ${repo}`);
    return null;
  }
  const contractPath = resolveContractPath(opts.contractSpec);
  if (!contractPath) {
    reasons.push(
      `acceptance contract not found: "${opts.contractSpec}" — give a path to acceptance.json (or a dir containing it) or an id under PITSTOP_ACCEPTANCE_HOME`,
    );
    return null;
  }
  result.contractPath = contractPath;
  const contractHash = sha256(fs.readFileSync(contractPath, "utf8"));
  result.contractHash = contractHash;
  result.contractExternal = !insideRepo(repo, contractPath);
  const contract = loadContract(contractPath);
  if ("error" in contract) {
    reasons.push(contract.error);
    return null;
  }
  result.contractId = contract.id;
  const auth = contractAuthorization(repo, contractPath, contractHash, opts.authorize === true);
  if (auth.status === "TAMPERED") {
    reasons.push(auth.reason!);
    result.verdict = "INTEGRITY_FAILURE";
    return null;
  }
  if (auth.status === "first-pin") notes.push("in-repo contract pinned for the first time — future changes require --authorize");
  if (auth.status === "reauthorized") notes.push("contract re-authorized explicitly (--authorize) — new version pinned");
  return contract;
}

function resolveAcceptanceRefs(
  repo: string,
  result: AcceptanceResult,
  reasons: string[],
): { candidateSha: string; baselineSha: string | null } | null {
  const candidateSha = resolveSha(repo, result.candidateRef);
  if (!candidateSha) {
    reasons.push(`candidate checkout failed: cannot resolve ref '${result.candidateRef}'`);
    return null;
  }
  result.candidateSha = candidateSha;
  let baselineSha: string | null = null;
  if (result.baselineRef) {
    baselineSha = resolveSha(repo, result.baselineRef);
    if (!baselineSha) {
      reasons.push(`baseline checkout failed: cannot resolve ref '${result.baselineRef}'`);
      return null;
    }
    result.baselineSha = baselineSha;
  }
  return { candidateSha, baselineSha };
}

async function acceptanceCriterionEvidence(
  requirementId: string,
  criterion: AcceptanceCriterion,
  root: string,
  timeoutMs: number,
  appError: string | null,
): Promise<CriterionEvidence> {
  if (appError && criterion.type === "http") {
    return {
      requirementId,
      criterionId: criterion.id,
      type: criterion.type,
      expected: `${criterion.method ?? "GET"} ${criterion.url}`,
      observed: appError,
      pass: null,
      durationMs: 0,
      timestamp: new Date().toISOString(),
    };
  }
  const ev = await runCriterion(criterion, root, timeoutMs);
  ev.requirementId = requirementId;
  return ev;
}

async function runAcceptanceSide(
  repo: string,
  sha: string,
  contract: AcceptanceContract,
  timeoutMs: number,
  needsApp: boolean,
  state: AcceptanceRunState,
): Promise<CriterionEvidence[]> {
  const wt = await createWorktree(repo, sha);
  state.createdWorktrees.push(wt.path);
  let appError: string | null = null;
  if (needsApp && contract.start) {
    const boot = await bootApp(wt.path, contract.start, timeoutMs);
    if (boot.error) appError = boot.error;
    else state.appProc = boot.proc;
  } else if (needsApp && !contract.start) {
    appError = "contract has http criteria but no start command — the app cannot be booted for verification";
  }
  const out: CriterionEvidence[] = [];
  for (const req of contract.requirements) {
    for (const c of req.criteria) {
      out.push(await acceptanceCriterionEvidence(req.id, c, wt.path, timeoutMs, appError));
    }
  }
  if (state.appProc) {
    await killTree(state.appProc, wt.path);
    state.appProc = null;
  }
  return out;
}

function applyAcceptanceBaseline(result: AcceptanceResult, baselineEv: CriterionEvidence[]): void {
  for (const ev of result.evidence) {
    const b = baselineEv.find((x) => x.requirementId === ev.requirementId && x.criterionId === ev.criterionId);
    if (b) ev.baselinePass = b.pass;
  }
  result.discriminative = result.evidence.filter((e) => e.baselinePass === false).length;
}

function rollupAcceptanceRequirements(
  contract: AcceptanceContract,
  evidence: CriterionEvidence[],
): AcceptanceResult["requirements"] {
  return contract.requirements.map((r) => {
    const evs = evidence.filter((e) => e.requirementId === r.id);
    const satisfied = evs.every((e) => e.pass === true) ? true : evs.some((e) => e.pass === false) ? false : null;
    return { id: r.id, description: r.description, satisfied };
  });
}

function applyAcceptanceVerdict(result: AcceptanceResult, reasons: string[], notes: string[]): void {
  const failed = result.evidence.filter((e) => e.pass === false);
  const unproven = result.evidence.filter((e) => e.pass === null);
  if (failed.length > 0) {
    result.verdict = "NOT_SATISFIED";
    reasons.push(
      `${failed.length} of ${result.totalCriteria} acceptance criteria FAILED (${failed.map((f) => `${f.requirementId}/${f.criterionId}`).join(", ")}) — the requirement is not satisfied`,
    );
    return;
  }
  if (unproven.length > 0) {
    result.verdict = "UNPROVEN";
    reasons.push(
      `${unproven.length} of ${result.totalCriteria} acceptance criteria could not be verified (${unproven.map((f) => `${f.requirementId}/${f.criterionId}`).join(", ")}) — no verdict is possible without observable evidence`,
    );
    return;
  }
  if (result.baselineRef && result.discriminative === 0) {
    result.verdict = "UNPROVEN";
    reasons.push(
      "every acceptance criterion already passed on the BASELINE — the contract does not discriminate this change, so the pass is not evidence of the agent's work",
    );
    return;
  }
  result.verdict = "SATISFIED";
  reasons.push(
    result.baselineRef
      ? `all ${result.totalCriteria} acceptance criteria pass on the candidate and ${result.discriminative} discriminate against the baseline — the requirements are observably satisfied`
      : `all ${result.totalCriteria} acceptance criteria pass on the candidate (no baseline supplied — pass is not baseline-backed)`,
  );
  if (!result.baselineRef) notes.push("supply --baseline so the contract proves it can discriminate");
}

async function verifyAcceptanceImpl(opts: AcceptanceOptions): Promise<AcceptanceResult> {
  const repo = path.resolve(opts.repo);
  const reasons: string[] = [];
  const notes: string[] = [];
  const state: AcceptanceRunState = { appProc: null, createdWorktrees: [] };
  const result = initialAcceptanceResult(repo, opts, reasons, notes);

  try {
    const contract = prepareAcceptanceContract(repo, opts, result, reasons, notes);
    if (!contract) return result;
    const refs = resolveAcceptanceRefs(repo, result, reasons);
    if (!refs) return result;
    const timeoutMs = opts.timeoutMs ?? contract.timeoutMs ?? 60000;
    const needsApp = contract.requirements.some((r) => r.criteria.some((c) => c.type === "http"));

    result.evidence = await runAcceptanceSide(repo, refs.candidateSha, contract, timeoutMs, needsApp, state);
    result.totalCriteria = result.evidence.length;

    if (refs.baselineSha) {
      const baselineEv = await runAcceptanceSide(repo, refs.baselineSha, contract, timeoutMs, needsApp, state);
      applyAcceptanceBaseline(result, baselineEv);
    }

    result.requirements = rollupAcceptanceRequirements(contract, result.evidence);
    applyAcceptanceVerdict(result, reasons, notes);
    return result;
  } finally {
    if (state.appProc) await killTree(state.appProc, repo);
    for (const wt of state.createdWorktrees) {
      await removeWorktree(repo, wt);
    }
  }
}

/** Seal the acceptance evidence into .pitstop/ (agent-visible; contains full per-criterion evidence). */
export function sealAcceptanceResult(result: AcceptanceResult): AcceptanceResult {
  const outDir = path.join(result.repo, ".pitstop");
  fs.mkdirSync(outDir, { recursive: true });
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const sealedPath = path.join(outDir, `acceptance-${ts}.json`);
  const doc = {
    timestamp: new Date().toISOString(),
    repo: result.repo,
    candidateBinding: result.candidateBinding,
    contract: { id: result.contractId, path: result.contractPath, hash: result.contractHash, external: result.contractExternal },
    candidate: { ref: result.candidateRef, sha: result.candidateSha },
    baseline: { ref: result.baselineRef, sha: result.baselineSha },
    requirements: result.requirements,
    // named `criteria` (NOT `evidence`): the seal block is stored under the key
    // `evidence`, and canonicalize EXCLUDES that key from the digest — a field
    // named `evidence` would be silently outside tamper protection.
    criteria: result.evidence,
    verdict: result.verdict,
    reasons: result.reasons,
    notes: result.notes,
    discriminative: result.discriminative,
    totalCriteria: result.totalCriteria,
  };
  const sealed = sealRedacted(doc, `acceptance verification for ${result.contractId}`);
  fs.writeFileSync(sealedPath, JSON.stringify(sealed, null, 2));
  return { ...result, sealedPath, sealed: (sealed as any).evidence };
}

export function checkAcceptanceEvidence(file: string): EvidenceCheck {
  return checkEvidenceFile(file);
}

export function acceptancePinPath(repo: string): string {
  return path.join(repo, ".pitstop", "acceptance-pin.json");
}

export function verifyAcceptance(opts: Parameters<typeof verifyAcceptanceImpl>[0]): ReturnType<typeof verifyAcceptanceImpl> {
  return candidateRun(opts.repo, () => verifyAcceptanceImpl(opts));
}
