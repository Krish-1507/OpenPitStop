import { candidateRun, type CandidateBinding } from "../candidate.js";
import fs from "node:fs";
import path from "node:path";
import { sealRedacted, checkEvidence, type OpenPitStopEvidence, type EvidenceCheck } from "../evidence.js";
import { redactDeep } from "../security/redact.js";
import { buildUnderstanding, type RepoUnderstanding } from "../understand/index.js";
import { runTestLayer, parseTestCounts, failingTestNames, type LayerRun, type TestLayerSpec } from "../commands/test.js";

/**
 * stack.ts — FULL VERIFICATION STACK ("beyond: did the test pass?").
 *
 * A production change must do more than make a test green. The stack runs
 * every verification layer the repo actually has — unit / integration / e2e
 * tests, type checks, lints, builds — and, critically, DIAGNOSES failures
 * instead of just reporting them:
 *
 *   "error TS2345 at src/x.ts:42"   → type-error   (a signature changed somewhere)
 *   "Cannot find module"            → missing-dependency (environment, not code)
 *   "AssertionError"                → assertion-failure (behavior changed)
 *   "SyntaxError"                   → syntax-error
 *   "eslint rule x/y"               → lint-violation (which rule, where)
 *   timeout                         → timeout
 *
 * A diagnosis tells the agent WHAT KIND of failure it is and WHERE — so the
 * fix is targeted instead of "randomly edit until the error disappears".
 * OpenPitStop never auto-edits; it hands the diagnosis back.
 *
 * Layers that don't apply to the repo are SKIPPED with the reason — never
 * invented, never silently dropped.
 */

export type StackLayerKind = "unit" | "integration" | "e2e" | "typecheck" | "lint" | "build";

export interface StackDiagnosis {
  category:
    | "type-error"
    | "missing-dependency"
    | "assertion-failure"
    | "syntax-error"
    | "lint-violation"
    | "environment"
    | "timeout"
    | "none"
    | "unclassified";
  summary: string;
  locations: string[];
}

export interface StackLayerResult {
  id: string;
  kind: StackLayerKind;
  command: string;
  status: "PASS" | "FAIL" | "SKIPPED";
  exitCode: number | null;
  durationMs: number;
  counts?: { passed: number; failed: number; total: number };
  failing?: string[];
  diagnosis?: StackDiagnosis;
  skipReason?: string;
}

export type StackVerdict = "STACK_PASS" | "STACK_FAIL" | "STACK_UNPROVEN";

export interface StackResult {
  candidateBinding?: CandidateBinding | null;
  repo: string;
  generatedAt: string;
  layers: StackLayerResult[];
  verdict: StackVerdict;
  reasons: string[];
  failedLayers: string[];
  sealedPath?: string;
  sealed?: OpenPitStopEvidence;
}

const TS_ERROR_LABELS: Record<string, string> = {
  TS6133: "unused declaration",
  TS6196: "unused declaration",
  TS6192: "unused import",
  TS2304: "missing name",
  TS2307: "missing module",
  TS2552: "missing name",
  TS2345: "argument type mismatch",
  TS2322: "assignment type mismatch",
  TS2416: "type mismatch",
  TS2739: "missing properties",
  TS2741: "missing required property",
  TS2769: "no matching overload",
  TS2339: "property does not exist on the type",
  TS2554: "wrong number of arguments",
  TS7006: "implicit any parameter",
  TS7031: "implicit any binding",
  TS18048: "possibly undefined value",
  TS2532: "possibly undefined object",
  TS2531: "possibly null object",
  TS7016: "missing type declaration",
  TS7017: "missing type declaration",
};

function extractFailureLocations(text: string): string[] {
  const locations: string[] = [];
  // Windows drive paths may contain spaces (for example
  // "D:\\KrishJ Web Portfolio\\project\\src\\App.tsx"). The relative-path
  // branch stays character-bounded so prose is not mistaken for a file.
  const locRe =
    /((?:[A-Za-z]:[^:*?"<>|\r\n]+?|[A-Za-z0-9_./\\-]+)\.(?:tsx|ts|jsx|js|mjs|cjs))(?::(\d+)(?::(\d+))?|\((\d+),(\d+)\))?/g;
  let m: RegExpExecArray | null;
  while ((m = locRe.exec(text)) && locations.length < 10) {
    const line = m[2] ?? m[4];
    const column = m[3] ?? m[5];
    const loc = line ? `${m[1]}:${line}${column ? ":" + column : ""}` : m[1];
    if (loc && !locations.includes(loc)) locations.push(loc);
  }
  return locations;
}

function diagnoseTypeFailure(text: string, locations: string[]): StackDiagnosis {
  const codes = [...new Set([...text.matchAll(/error\s+(TS\d+)/g)].map((x) => x[1]))].slice(0, 5);
  const code = codes[0] ?? "TS";
  const label = TS_ERROR_LABELS[code] ?? "type error";
  // Keep the compiler's own first message so the user can act on the symbol,
  // not on a generic sentence that may describe the wrong failure.
  const first = text.split(/\r?\n/).find((line) => /\berror\s+TS\d+/.test(line)) ?? "";
  const detail = first.replace(/^.*?\berror\s+TS\d+:\s*/, "").trim().slice(0, 180);
  const codeList = codes.join(", ");
  return {
    category: "type-error",
    summary: `${label} (${codeList})${detail ? `: ${detail}` : ""}`,
    locations,
  };
}

function diagnoseLintFailure(text: string, locations: string[]): StackDiagnosis {
  // ESLint's stylish formatter ends each finding with the rule id. Built-in
  // rules (prefer-const, no-unused-vars) have no slash; plugin rules have one
  // or are scoped. Also accept JSON formatter output.
  const rules: string[] = [];
  for (const match of text.matchAll(/^\s*\d+:\d+\s+(?:error|warning)\s+.*?\s{2,}([@A-Za-z][\w@/-]*)\s*$/gm)) {
    rules.push(match[1]);
  }
  for (const match of text.matchAll(/"ruleId"\s*:\s*"([^"]+)"/g)) rules.push(match[1]);
  const unique = [...new Set(rules)].slice(0, 8);
  const problems = text.match(/(\d+)\s+problems?\s*\(/)?.[1];
  return {
    category: "lint-violation",
    summary: unique.length
      ? `lint rules violated: ${unique.join(", ")}`
      : problems
        ? `${problems} lint problem(s)`
        : "lint violations detected",
    locations,
  };
}

/** Deterministic failure diagnosis from runner output. */
export function diagnoseFailure(kind: StackLayerKind, output: string, timedOut: boolean): StackDiagnosis {
  if (timedOut) return { category: "timeout", summary: "the layer exceeded its time budget — possibly a hang or an interactive prompt", locations: [] };
  const text = `${output}`;
  const locations = extractFailureLocations(text);
  if (/\berror\s+TS\d+/.test(text)) return diagnoseTypeFailure(text, locations);
  if (/Cannot find module|MODULE_NOT_FOUND|Cannot find package/.test(text)) {
    const mod = text.match(/Cannot find (?:module|package)\s+'?([^'":\n]+?)'?\s*./)?.[1];
    return { category: "missing-dependency", summary: `missing dependency${mod ? `: ${mod}` : ""} — environment/dependency problem, not a behavior change`, locations };
  }
  if (/SyntaxError/.test(text)) {
    return { category: "syntax-error", summary: "syntax error — the file does not parse", locations };
  }
  if (kind === "lint") return diagnoseLintFailure(text, locations);
  if (/AssertionError|assert\.|expect\(|Assertion failed/.test(text)) {
    const names = failingTestNames(text, 5);
    return {
      category: "assertion-failure",
      summary: names.length ? `behavioral assertion failure in: ${names.join("; ")}` : "a behavioral assertion failed — the change altered observable behavior",
      locations,
    };
  }
  if (/ECONNREFUSED|EADDRINUSE|EACCES|EPERM|ENOENT/.test(text)) {
    return { category: "environment", summary: "environment-level failure (port/permission/file) — not necessarily a code problem", locations };
  }
  if (kind === "build" && /Build failed|Compilation error|failed to compile/i.test(text)) {
    return { category: "syntax-error", summary: "build failed — see locations", locations };
  }
  return { category: "unclassified", summary: "failure not recognized by the taxonomy — read the captured output in the evidence", locations };
}

function layerCommand(u: RepoUnderstanding, kind: StackLayerKind): string | null {
  return (u.verificationCommands as Record<string, string | undefined>)[kind] ?? null;
}

function makeSkippedLayer(kind: StackLayerKind, skipReason: string): StackLayerResult {
  return { id: kind, kind, command: "", status: "SKIPPED", exitCode: null, durationMs: 0, skipReason };
}

function testLayerDiagnosis(kind: StackLayerKind, run: LayerRun, failing: string[]): StackLayerResult["diagnosis"] {
  if (run.status === "failed") {
    if (failing.length > 0) {
      return {
        category: "assertion-failure",
        summary: `behavioral assertion failure in: ${failing.slice(0, 5).join("; ")}`,
        locations: [],
      };
    }
    return diagnoseFailure(kind, run.note ?? "", false);
  }
  if (run.status === "error") return diagnoseFailure(kind, run.note ?? "", false);
  if (run.status === "ok") return { category: "none", summary: "all checks passed", locations: [] };
  return undefined;
}

function buildTestLayerResult(kind: StackLayerKind, spec: TestLayerSpec, run: LayerRun): StackLayerResult {
  const failing = run.failing ?? [];
  const counts = { passed: run.passed, failed: run.failed, total: run.total };
  // a failing test layer IS an assertion failure (the runner gives us the
  // failing names, not the raw output); runner errors go through the taxonomy
  const diagnosis = testLayerDiagnosis(kind, run, failing);
  return {
    id: kind, kind,
    command: spec.cmd ?? spec.script ?? kind,
    status: run.status === "ok" ? "PASS" : run.status === "skipped" ? "SKIPPED" : "FAIL",
    exitCode: run.status === "ok" ? 0 : 1,
    durationMs: run.durationMs ?? 0,
    counts,
    failing: failing.slice(0, 10),
    diagnosis,
    skipReason: run.status === "skipped" ? "layer reported skipped" : undefined,
  };
}

async function runTestLayers(
  repo: string,
  u: RepoUnderstanding,
  wanted: (kind: StackLayerKind) => boolean,
  timeoutMs: number,
  layers: StackLayerResult[],
): Promise<void> {
  // ---- test layers (unit / integration / e2e) via the existing pyramid runner
  const layerKinds: StackLayerKind[] = ["unit", "integration", "e2e"];
  for (const kind of layerKinds) {
    if (!wanted(kind)) continue;
    const spec = u.testLayers.find((l) => l.layer === kind);
    if (!spec) {
      layers.push(makeSkippedLayer(kind, `no ${kind} suite discovered in this repo`));
      continue;
    }
    const run = await runTestLayer(repo, spec, timeoutMs);
    layers.push(buildTestLayerResult(kind, spec, run));
  }
}

async function executeLayerCommand(
  repo: string,
  cmd: string,
  timeoutMs: number,
): Promise<{ exitCode: number; output: string; timedOut: boolean }> {
  let exitCode: number;
  let output: string;
  let timedOut = false;
  try {
    const { execa } = await import("execa");
    const res = await execa(cmd, [], {
      cwd: repo, shell: true, windowsHide: true, reject: false,
      timeout: timeoutMs, maxBuffer: 50 * 1024 * 1024,
      env: (() => { const e = { ...process.env }; delete (e as any).NODE_TEST_CONTEXT; return e; })() as any,
    });
    exitCode = typeof res.exitCode === "number" ? res.exitCode : -1;
    output = `${res.stdout ?? ""}\n${res.stderr ?? ""}`;
    timedOut = res.timedOut ?? false;
  } catch (err: any) {
    exitCode = -1;
    output = err?.message ?? String(err);
  }
  return { exitCode, output, timedOut };
}

function commandSkipReason(kind: StackLayerKind): string {
  const hint = kind === "typecheck" ? "tsconfig.json" : kind === "lint" ? "eslint" : "build script";
  return `no ${kind} command detected (no npm script, no ${hint})`;
}

function buildCommandLayerResult(
  kind: StackLayerKind,
  cmd: string,
  result: { exitCode: number; output: string; timedOut: boolean },
  started: number,
): StackLayerResult {
  const pass = !result.timedOut && result.exitCode === 0;
  const counts = parseTestCounts(result.output);
  return {
    id: kind, kind, command: cmd,
    status: pass ? "PASS" : "FAIL",
    exitCode: result.exitCode, durationMs: Date.now() - started,
    counts: counts.total > 0 ? counts : undefined,
    diagnosis: pass ? { category: "none", summary: "clean", locations: [] } : diagnoseFailure(kind, result.output, result.timedOut),
  };
}

async function runCommandLayers(
  repo: string,
  u: RepoUnderstanding,
  wanted: (kind: StackLayerKind) => boolean,
  timeoutMs: number,
  layers: StackLayerResult[],
): Promise<void> {
  // ---- typecheck / lint / build
  for (const kind of ["typecheck", "lint", "build"] as StackLayerKind[]) {
    if (!wanted(kind)) continue;
    const cmd = layerCommand(u, kind);
    if (!cmd) {
      layers.push(makeSkippedLayer(kind, commandSkipReason(kind)));
      continue;
    }
    const started = Date.now();
    const result = await executeLayerCommand(repo, cmd, timeoutMs);
    layers.push(buildCommandLayerResult(kind, cmd, result, started));
  }
}

function stackVerdict(layers: StackLayerResult[], failedLayers: StackLayerResult[]): StackVerdict {
  if (failedLayers.length > 0) return "STACK_FAIL";
  if (layers.every((l) => l.status === "SKIPPED")) return "STACK_UNPROVEN";
  return "STACK_PASS";
}

function buildStackReasons(
  verdict: StackVerdict,
  layers: StackLayerResult[],
  failedLayers: StackLayerResult[],
): string[] {
  const reasons: string[] = [];
  if (verdict === "STACK_FAIL") {
    for (const l of failedLayers) {
      reasons.push(
        `${l.kind}: ${l.diagnosis ? `${l.diagnosis.category} — ${l.diagnosis.summary}` : "failed"}${l.diagnosis?.locations.length ? ` (${l.diagnosis.locations.slice(0, 3).join(", ")})` : ""}`,
      );
    }
  } else if (verdict === "STACK_UNPROVEN") {
    reasons.push("no verification layer is configured for this repo — nothing to run");
  } else {
    reasons.push(`all ${layers.filter((l) => l.status === "PASS").length} configured verification layer(s) pass`);
  }
  return reasons;
}

async function runVerifyStackImpl(opts: {
  repo: string;
  timeoutMs?: number;
  only?: StackLayerKind[];
}): Promise<StackResult> {
  const repo = path.resolve(opts.repo);
  const timeoutMs = opts.timeoutMs ?? 300000;
  const u = buildUnderstanding(repo);
  const wanted = (k: StackLayerKind) => (opts.only ? opts.only.includes(k) : true);
  const layers: StackLayerResult[] = [];

  await runTestLayers(repo, u, wanted, timeoutMs, layers);
  await runCommandLayers(repo, u, wanted, timeoutMs, layers);

  const failedLayers = layers.filter((l) => l.status === "FAIL");
  const verdict = stackVerdict(layers, failedLayers);
  const reasons = buildStackReasons(verdict, layers, failedLayers);

  return {
    repo,
    generatedAt: new Date().toISOString(),
    layers,
    verdict,
    reasons,
    failedLayers: failedLayers.map((l) => l.kind),
  };
}

export function sealStackResult(result: StackResult): StackResult {
  const safe = redactDeep(result);
  const outDir = path.join(safe.repo, ".pitstop");
  fs.mkdirSync(outDir, { recursive: true });
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const sealedPath = path.join(outDir, `verify-stack-${ts}.json`);
  const doc = sealRedacted({
    timestamp: safe.generatedAt,
    repo: safe.repo,
    candidateBinding: safe.candidateBinding,
    layers: safe.layers,
    verdict: safe.verdict,
    reasons: safe.reasons,
    failedLayers: safe.failedLayers,
  }, `verification stack for ${safe.repo}`);
  fs.writeFileSync(sealedPath, JSON.stringify(doc, null, 2));
  return { ...safe, sealedPath, sealed: (doc as any).evidence };
}

export function checkStackEvidence(file: string): EvidenceCheck {
  try {
    const raw = fs.readFileSync(file, "utf8");
    const doc = JSON.parse(raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw);
    return checkEvidence(doc);
  } catch (e: any) {
    return { status: "tampered", digest: "", reason: e.message };
  }
}

export function runVerifyStack(opts: Parameters<typeof runVerifyStackImpl>[0]): ReturnType<typeof runVerifyStackImpl> {
  return candidateRun(opts.repo, () => runVerifyStackImpl(opts));
}
