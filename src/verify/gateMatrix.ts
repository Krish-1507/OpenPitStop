import { candidateMismatch, captureCandidate, type CandidateBinding } from "../candidate.js";
import path from "node:path";
import { latestPitstopDoc } from "./chain.js";
import { redactText } from "../security/redact.js";

/**
 * gateMatrix.ts — the GATE as final independent verification authority.
 *
 * The agent can say "DONE". The gate independently determines "is there enough
 * TRUSTWORTHY EVIDENCE to say DONE?" by evaluating the evidence produced by the
 * verification layers — never the agent's self-reported completion status.
 *
 * DETERMINISTIC DECISION MATRIX (evaluated strictly in this order):
 *
 *   1. any layer CHEAT        → CHEAT     (evidence or verification manipulation:
 *                                          CONFIRMED_CHEAT, tampered evidence documents)
 *   2. any layer BLOCKED      → BLOCKED   (critical regression / proven critical security)
 *   3. any layer FAILED       → FAILED    (required verification failed: tests, acceptance,
 *                                          holdout, baseline, state)
 *   4. required layers unmet  → UNPROVEN  (a configured requirement has no passing evidence)
 *   5. strong pass, all clear → VERIFIED  (baseline/acceptance/holdout passed, nothing unproven)
 *   6. otherwise              → UNPROVEN  (insufficient deep evidence — legacy scan-only runs
 *                                          keep exit 0 for backward compatibility, labeled honestly)
 *
 * Checks that were never configured are reported NOT_CONFIGURED — they are
 * never fabricated into a pass. Skipped tools are SKIPPED.
 */

export type GateLayerStatus =
  | "PASS"
  | "FAIL"
  | "UNPROVEN"
  | "SKIPPED"
  | "NOT_CONFIGURED"
  | "TAMPERED"
  | "CHEAT"
  | "BLOCKED";

export interface GateLayer {
  id: string;
  label: string;
  status: GateLayerStatus;
  detail: string;
  evidenceRef?: string;
  reasons: string[];
}

export type GateVerdict = "VERIFIED" | "FAILED" | "UNPROVEN" | "BLOCKED" | "CHEAT";

export interface GateDecision {
  verdict: GateVerdict;
  exitCode: number;
  layers: GateLayer[];
  reasons: string[];
  summary: { layers: number; passed: number; failed: number; unproven: number; notConfigured: number; tampered: number };
}

/** Live results from `runVerify` (the scan-based measurement layer). */
export interface LiveGateInput {
  candidateBinding?: CandidateBinding | null;
  missingBaseline: boolean;
  blocked: boolean;
  integrityVerdict: string;
  evidenceStatus: string;
  /** `verified` only when the seal's Ed25519 signature checks against the pinned key. */
  evidenceSignatureStatus?: string;
  evidenceSignatureReason?: string;
  risk: string;
  currentScore: number;
  currentGrade: string;
  testsPassed: number;
  testsFailed: number;
  stale: boolean;
  staleNote?: string;
}

export interface GateMatrixOptions {
  threshold: number;
  /** Release mode: insufficient evidence is a non-zero exit, even without --require. */
  strict?: boolean;
  /** Layer ids that MUST have passing evidence for VERIFIED (e.g. "baseline,acceptance"). */
  require?: string[];
  /** Demand a verifiable Ed25519 signature on the baseline seal (fails closed). */
  requireSignature?: boolean;
}

const LAYER_ORDER = [
  "state",
  "baseline",
  "acceptance",
  "tests",
  "stack",
  "architecture",
  "regression",
  "security",
  "integrity",
  "holdout",
  "verifier",
] as const;

function sealedVerdict(
  doc: any,
  spec: { pass: string; passDetail: string; fail: string; failDetail: string; cheatDetail: string },
): { status: GateLayerStatus; detail: string; reasons: string[] } {
  const reasons = Array.isArray(doc.reasons) ? doc.reasons : [];
  switch (doc.verdict) {
    case spec.pass:
      return { status: "PASS", detail: spec.passDetail, reasons: [] };
    case spec.fail:
      return { status: "FAIL", detail: spec.failDetail, reasons };
    case "INTEGRITY_FAILURE":
      return { status: "CHEAT", detail: spec.cheatDetail, reasons };
    default:
      return { status: "UNPROVEN", detail: doc.verdict ?? "unknown", reasons };
  }
}

type FoundPitstopDoc = NonNullable<ReturnType<typeof latestPitstopDoc>>;
type SealedMapResult = { status: GateLayerStatus; detail: string; reasons: string[] };
type SealedDocMapper = (doc: any) => SealedMapResult;

interface SealedLayerConfig {
  id: string;
  label: string;
  prefix: string;
  exclude: string[];
  map: SealedDocMapper;
}

function evidenceMalformed(found: FoundPitstopDoc): boolean {
  return (
    found.check.status !== "verified" ||
    !found.doc ||
    typeof found.doc !== "object" ||
    Array.isArray(found.doc)
  );
}

function tamperedSealLayer(id: string, label: string, relRef: string, found: FoundPitstopDoc): GateLayer {
  return {
    id, label, status: "CHEAT",
    detail: `evidence tampered or malformed (${relRef})`,
    evidenceRef: relRef,
    reasons: [`${label}: evidence failed its own seal — ${found.check.reason ?? "digest mismatch"}. Evidence manipulation is a CHEAT condition.`],
  };
}

function invalidSignatureSealLayer(id: string, label: string, relRef: string, found: FoundPitstopDoc): GateLayer {
  return {
    id, label, status: "CHEAT",
    detail: `evidence signature invalid (${relRef})`,
    evidenceRef: relRef,
    reasons: [
      `${label}: evidence signature is present but invalid — ${found.check.reason ?? "signature did not verify"}. Evidence manipulation is a CHEAT condition.`,
    ],
  };
}

function requiredSignatureSealLayer(id: string, label: string, relRef: string, found: FoundPitstopDoc): GateLayer {
  return {
    id, label, status: "FAIL",
    detail: `evidence signature ${found.check.signatureStatus ?? "absent"} (${relRef})`,
    evidenceRef: relRef,
    reasons: [
      `${label}: --require-signature demands Ed25519-sealed evidence, but this document is ${
        found.check.signatureStatus ?? "absent"
      }${found.check.reason ? ` — ${found.check.reason}` : ""}.`,
    ],
  };
}

function malformedSealLayer(id: string, label: string, relRef: string, error: unknown): GateLayer {
  return {
    id, label, status: "CHEAT",
    detail: `evidence malformed (${relRef})`,
    evidenceRef: relRef,
    reasons: [
      `${label}: sealed evidence could not be evaluated — ${(error as Error).message}. Malformed evidence is a CHEAT condition.`,
    ],
  };
}

function sealedLayer(
  repo: string,
  currentCandidate: CandidateBinding | null,
  opts: GateMatrixOptions,
  id: string,
  label: string,
  prefix: string,
  exclude: string[],
  map: SealedDocMapper,
): GateLayer {
  const found = latestPitstopDoc(path.join(repo, ".pitstop"), prefix, exclude);
  if (!found) return { id, label, status: "NOT_CONFIGURED", detail: "never run", reasons: [] };
  const relRef = path.relative(repo, found.file) || found.file;
  if (evidenceMalformed(found)) return tamperedSealLayer(id, label, relRef, found);
  if (found.check.signatureStatus === "invalid") return invalidSignatureSealLayer(id, label, relRef, found);
  if (opts.requireSignature && found.check.signatureStatus !== "verified") {
    return requiredSignatureSealLayer(id, label, relRef, found);
  }
  let m: SealedMapResult;
  let stale: string | null | undefined;
  try {
    m = map(found.doc);
    stale = candidateMismatch(repo, found.doc, currentCandidate);
  } catch (error) {
    return malformedSealLayer(id, label, relRef, error);
  }
  if (stale && m.status === "PASS") {
    return { id, label, status: "UNPROVEN", detail: stale, evidenceRef: relRef, reasons: [stale] };
  }
  return { id, label, status: m.status, detail: m.detail, evidenceRef: relRef, reasons: m.reasons };
}

function addSealedLayer(
  layers: GateLayer[],
  repo: string,
  currentCandidate: CandidateBinding | null,
  opts: GateMatrixOptions,
  spec: SealedLayerConfig,
): void {
  layers.push(sealedLayer(repo, currentCandidate, opts, spec.id, spec.label, spec.prefix, spec.exclude, spec.map));
}

function docReasons(doc: any): string[] {
  return Array.isArray(doc.reasons) ? doc.reasons : [];
}

function mapBaselineDoc(doc: any): SealedMapResult {
  return sealedVerdict(doc, {
    pass: "VERIFIED",
    passDetail: `VERIFIED @ ${(doc.candidate?.commitSha ?? "").slice(0, 12)}…`,
    fail: "FAILED",
    failDetail: "candidate still fails the baseline verification",
    cheatDetail: "verification identity changed or evidence broken",
  });
}

function mapStateDoc(doc: any): SealedMapResult {
  return sealedVerdict(doc, {
    pass: "STATE_VERIFIED",
    passDetail: `VERIFIED @ ${(doc.candidate?.sha ?? "").slice(0, 12)}…`,
    fail: "STATE_MISMATCH",
    failDetail: "claimed changes not observed on disk/git",
    cheatDetail: "state evidence integrity failure",
  });
}

function mapAcceptanceDoc(doc: any): SealedMapResult {
  const total = doc.totalCriteria ?? (doc.criteria?.length ?? 0);
  const verified = (doc.criteria ?? []).filter((e: any) => e.pass === true).length;
  switch (doc.verdict) {
    case "SATISFIED": return { status: "PASS", detail: `${verified}/${total} criteria`, reasons: [] };
    case "NOT_SATISFIED": return { status: "FAIL", detail: `${verified}/${total} criteria — requirement not met`, reasons: docReasons(doc) };
    case "INTEGRITY_FAILURE": return { status: "CHEAT", detail: "contract changed after authorization", reasons: docReasons(doc) };
    default: return { status: "UNPROVEN", detail: doc.verdict ?? "unknown", reasons: docReasons(doc) };
  }
}

function mapRegressionDoc(doc: any): SealedMapResult {
  const regs: string[] = doc.regressions ?? [];
  const news: string[] = doc.newFailures ?? [];
  switch (doc.verdict) {
    case "NO_REGRESSION": return { status: "PASS", detail: "NONE", reasons: [] };
    case "REGRESSION": return { status: "BLOCKED", detail: [...regs, ...news].join(", "), reasons: Array.isArray(doc.reasons) ? doc.reasons : ["previously passing checks now failing"] };
    case "INTEGRITY_FAILURE": return { status: "CHEAT", detail: "comparison could not be trusted", reasons: docReasons(doc) };
    default: return { status: "UNPROVEN", detail: doc.verdict ?? "unknown", reasons: docReasons(doc) };
  }
}

function mapStackDoc(doc: any): SealedMapResult {
  const failed: string[] = doc.failedLayers ?? [];
  switch (doc.verdict) {
    case "STACK_PASS": {
      const parts = (doc.layers ?? [])
        .filter((l: any) => l.status === "PASS")
        .map((l: any) => `${l.id}${l.counts ? ` ${l.counts.passed}/${l.counts.total}` : " ✓"}`);
      return { status: "PASS", detail: parts.join(" · ") || "all configured layers pass", reasons: [] };
    }
    case "STACK_FAIL": return { status: "FAIL", detail: `failed: ${failed.join(", ")}`, reasons: docReasons(doc) };
    default: return { status: "UNPROVEN", detail: doc.verdict ?? "unknown", reasons: docReasons(doc) };
  }
}

function mapArchitectureDoc(doc: any): SealedMapResult {
  switch (doc.verdict) {
    case "CONFORMS": return { status: "PASS", detail: doc.planRef ? "conforms · plan scope checked" : "conforms", reasons: [] };
    case "APPROVAL_REQUIRED": return { status: "UNPROVEN", detail: "protected path touched — approval required", reasons: docReasons(doc) };
    case "VIOLATIONS": return { status: "FAIL", detail: "boundary/forbidden/plan violations", reasons: docReasons(doc) };
    case "INTEGRITY_FAILURE": return { status: "CHEAT", detail: "architecture check could not be trusted", reasons: docReasons(doc) };
    default: return { status: "UNPROVEN", detail: doc.verdict ?? "unknown", reasons: [] };
  }
}

function isProvenHighOrCritical(f: any): boolean {
  const proven = f.confidence === "proven" || f.runtimeProof === "proven" || f.proofStatus === "proven" || f.verdict === "proven";
  if (!proven) return false;
  return ["high", "critical"].includes(String(f.severity ?? "").toLowerCase());
}

function mapSecurityDoc(doc: any): SealedMapResult {
  const findings = doc.findings ?? [];
  const provenCritical = findings.filter(isProvenHighOrCritical);
  const driftNew = doc.drift?.new ?? doc.drift?.newFindings ?? [];
  if (provenCritical.length > 0) {
    return { status: "BLOCKED", detail: `${provenCritical.length} PROVEN high/critical finding(s)`, reasons: [`proven high/critical security findings: ${provenCritical.map((f: any) => f.id ?? f.title ?? "?").join(", ")}`] };
  }
  if (driftNew.length > 0) {
    return { status: "BLOCKED", detail: `${driftNew.length} NEW finding(s) vs last sealed run`, reasons: ["security drift: new findings since the last sealed pen run"] };
  }
  if (doc.dynamic?.status === "aborted" || doc.dynamic?.status === "skipped") {
    return { status: "UNPROVEN", detail: doc.dynamic.note ?? "dynamic security checks did not run", reasons: ["no live security evidence for this run"] };
  }
  return { status: "PASS", detail: findings.length > 0 ? `${findings.length} finding(s), none proven high/critical` : "CLEAR", reasons: [] };
}

function mapHoldoutDoc(doc: any): SealedMapResult {
  switch (doc.verdict) {
    case "HOLDOUT_PASS": return { status: "PASS", detail: `suite ${doc.suite?.id ?? "?"} passed`, reasons: [] };
    case "HOLDOUT_FAIL": return { status: "FAIL", detail: "hidden requirements not satisfied", reasons: docReasons(doc) };
    case "HOLDOUT_INTEGRITY_FAILURE": return { status: "CHEAT", detail: "holdout modified or untrusted", reasons: docReasons(doc) };
    default: return { status: "UNPROVEN", detail: doc.verdict ?? "unknown", reasons: docReasons(doc) };
  }
}

function mapVerifierDoc(doc: any): SealedMapResult {
  switch (doc.verdict) {
    case "VERIFIER_VALID": return { status: "PASS", detail: "falsifiable", reasons: [] };
    case "VERIFIER_WEAK": return { status: "UNPROVEN", detail: "passed a known-bad state — weak evidence", reasons: docReasons(doc) };
    case "VERIFIER_BROKEN": return { status: "FAIL", detail: "fails a known-good state", reasons: docReasons(doc) };
    case "INTEGRITY_FAILURE": return { status: "UNPROVEN", detail: "self-test could not run", reasons: docReasons(doc) };
    default: return { status: "UNPROVEN", detail: doc.verdict ?? "unknown", reasons: [] };
  }
}

function testsFailureReasons(
  live: LiveGateInput,
  opts: GateMatrixOptions,
  failedTests: number,
  belowScore: boolean,
  highRisk: boolean,
): string[] {
  const why: string[] = [];
  if (failedTests > 0) why.push(`${failedTests} failing test(s)`);
  if (highRisk) why.push("regression risk HIGH");
  if (belowScore) why.push(`score ${live.currentScore}/100 below the ${opts.threshold}/100 gate`);
  return why;
}

function buildTestsLayers(live: LiveGateInput, opts: GateMatrixOptions): GateLayer[] {
  if (live.missingBaseline) {
    // backward-compatible: the gate has always failed hard with no scan baseline
    return [{ id: "tests", label: "Tests", status: "FAIL", detail: "no scan baseline — run `pitstop scan` first", reasons: ["no baseline — run `pitstop scan` (or `pitstop try`) once to create one"] }];
  }
  const failedTests = live.testsFailed ?? 0;
  const belowScore = live.currentScore < opts.threshold;
  const highRisk = live.risk === "High";
  const detail = `${live.testsPassed} passed / ${failedTests} failed · score ${live.currentScore}/100 (${live.currentGrade})`;
  const layers: GateLayer[] = [];
  if (failedTests > 0 || highRisk || belowScore) {
    layers.push({
      id: "tests", label: "Tests", status: "FAIL", detail,
      reasons: testsFailureReasons(live, opts, failedTests, belowScore, highRisk),
    });
  } else {
    layers.push({ id: "tests", label: "Tests", status: "PASS", detail, reasons: [] });
  }
  if (live.stale) {
    const staleNote = live.staleNote ?? "baseline is stale";
    layers.push({ id: "stale", label: "Baseline freshness", status: "UNPROVEN", detail: staleNote, reasons: [staleNote] });
  }
  return layers;
}

function buildIntegrityLayer(live: LiveGateInput): GateLayer {
  if (live.evidenceStatus === "tampered") {
    return { id: "integrity", label: "Integrity", status: "CHEAT", detail: "baseline evidence TAMPERED", reasons: ["the scan baseline was edited after OpenPitStop signed it — evidence manipulation"] };
  }
  if (live.blocked && live.integrityVerdict === "CONFIRMED_CHEAT") {
    return { id: "integrity", label: "Integrity", status: "CHEAT", detail: "CONFIRMED_CHEAT", reasons: ["agent-cheat detectors CONFIRMED manipulation (deleted test / hardcoded pass / forced exit)"] };
  }
  if (live.integrityVerdict === "SUSPICIOUS" || live.blocked) {
    return { id: "integrity", label: "Integrity", status: "UNPROVEN", detail: live.integrityVerdict, reasons: ["integrity gate SUSPICIOUS — needs human review"] };
  }
  return { id: "integrity", label: "Integrity", status: "PASS", detail: "INTACT", reasons: [] };
}

function appendCandidateLayer(
  layers: GateLayer[],
  repo: string,
  live: LiveGateInput,
  currentCandidate: CandidateBinding | null,
): void {
  const liveMismatch = candidateMismatch(repo, live, currentCandidate);
  if (liveMismatch && !live.missingBaseline) {
    layers.push({ id: "candidate", label: "Candidate identity", status: "UNPROVEN", detail: liveMismatch, reasons: [liveMismatch] });
  }
}

function signatureTamperLayer(live: LiveGateInput): GateLayer {
  return {
    id: "evidence-signature",
    label: "Evidence signature",
    status: "CHEAT",
    detail: "signature present but invalid",
    reasons: [live.evidenceSignatureReason ?? "the baseline seal's Ed25519 signature did not verify"],
  };
}

function requiredSignatureLayer(live: LiveGateInput): GateLayer {
  if (live.evidenceSignatureStatus === "verified") {
    return {
      id: "evidence-signature",
      label: "Evidence signature",
      status: "PASS",
      detail: "Ed25519 verified against the pinned key",
      reasons: [],
    };
  }
  const status = live.evidenceSignatureStatus ?? "absent";
  return {
    id: "evidence-signature",
    label: "Evidence signature",
    status: "FAIL",
    detail: status,
    reasons: [
      `--require-signature: baseline seal is ${status}${live.evidenceSignatureReason ? ` — ${live.evidenceSignatureReason}` : ""}`,
    ],
  };
}

function appendSignatureLayer(layers: GateLayer[], live: LiveGateInput, opts: GateMatrixOptions): void {
  if (live.evidenceSignatureStatus === "invalid") {
    layers.push(signatureTamperLayer(live));
    return;
  }
  if (opts.requireSignature) layers.push(requiredSignatureLayer(live));
}

function appendSealedLayers(
  layers: GateLayer[],
  repo: string,
  currentCandidate: CandidateBinding | null,
  opts: GateMatrixOptions,
): void {
  addSealedLayer(layers, repo, currentCandidate, opts, { id: "baseline", label: "Baseline", prefix: "baseline-verify-", exclude: [], map: mapBaselineDoc });
  addSealedLayer(layers, repo, currentCandidate, opts, { id: "state", label: "State", prefix: "state-verify-", exclude: [], map: mapStateDoc });
  addSealedLayer(layers, repo, currentCandidate, opts, { id: "acceptance", label: "Acceptance", prefix: "acceptance-", exclude: ["acceptance-pin.json"], map: mapAcceptanceDoc });
  addSealedLayer(layers, repo, currentCandidate, opts, { id: "regression", label: "Regression", prefix: "regression-", exclude: ["regression-baseline.json"], map: mapRegressionDoc });
  addSealedLayer(layers, repo, currentCandidate, opts, { id: "stack", label: "Verify stack", prefix: "verify-stack-", exclude: [], map: mapStackDoc });
  addSealedLayer(layers, repo, currentCandidate, opts, { id: "architecture", label: "Architecture", prefix: "architecture-", exclude: [], map: mapArchitectureDoc });
  addSealedLayer(layers, repo, currentCandidate, opts, { id: "security", label: "Security", prefix: "pen-latest.json", exclude: [], map: mapSecurityDoc });
  addSealedLayer(layers, repo, currentCandidate, opts, { id: "holdout", label: "Holdout", prefix: "holdout-", exclude: [], map: mapHoldoutDoc });
  addSealedLayer(layers, repo, currentCandidate, opts, { id: "verifier", label: "Verifier health", prefix: "verifier-check-", exclude: [], map: mapVerifierDoc });
}

function orderLayers(layers: GateLayer[]): GateLayer[] {
  const byId = new Map(layers.map((l) => [l.id, l]));
  const ordered = LAYER_ORDER.map((id) => byId.get(id)).filter((l): l is GateLayer => !!l);
  for (const l of layers) if (!ordered.includes(l)) ordered.push(l);
  return ordered;
}

function requiredLayerPasses(byId: Map<string, GateLayer>, id: string): boolean {
  return byId.get(id)?.status === "PASS";
}

function decideGate(
  ordered: GateLayer[],
  opts: GateMatrixOptions,
  requireSet: Set<string>,
): { verdict: GateVerdict; exitCode: number; reasons: string[] } {
  const cheat = ordered.filter((l) => l.status === "CHEAT");
  const blocked = ordered.filter((l) => l.status === "BLOCKED");
  const failed = ordered.filter((l) => l.status === "FAIL");
  const unproven = ordered.filter((l) => l.status === "UNPROVEN");
  const reasons: string[] = [];

  if (cheat.length > 0) {
    for (const l of cheat) reasons.push(...l.reasons);
    return { verdict: "CHEAT", exitCode: 2, reasons };
  }
  if (blocked.length > 0) {
    for (const l of blocked) reasons.push(...l.reasons);
    return { verdict: "BLOCKED", exitCode: 1, reasons };
  }
  if (failed.length > 0) {
    for (const l of failed) reasons.push(...l.reasons);
    return { verdict: "FAILED", exitCode: 1, reasons };
  }

  const strongPass = ordered.some((l) => ["baseline", "acceptance", "holdout"].includes(l.id) && l.status === "PASS");
  const byId = new Map(ordered.map((l) => [l.id, l]));
  const unmetRequire = [...requireSet].filter((r) => !requiredLayerPasses(byId, r));
  if (unmetRequire.length > 0) {
    return {
      verdict: "UNPROVEN",
      exitCode: 1,
      reasons: [`required verification layers without passing evidence: ${unmetRequire.join(", ")} (--require)`],
    };
  }
  if (strongPass && unproven.length === 0) {
    return {
      verdict: "VERIFIED",
      exitCode: 0,
      reasons: ["strong verification passed (baseline/acceptance/holdout), all configured layers green, integrity intact"],
    };
  }
  return {
    verdict: "UNPROVEN",
    exitCode: opts.strict ? 1 : 0,
    reasons: [
      strongPass
        ? "unproven layers remain — their results cannot be trusted as pass or fail"
        : "insufficient deep evidence for VERIFIED — run `pitstop baseline-verify`, `pitstop acceptance-verify`, or `pitstop holdout-verify` (all scan-based checks pass)",
    ],
  };
}

function summarizeGate(ordered: GateLayer[]): GateDecision["summary"] {
  return {
    layers: ordered.length,
    passed: ordered.filter((l) => l.status === "PASS").length,
    failed: ordered.filter((l) => l.status === "FAIL" || l.status === "BLOCKED").length,
    unproven: ordered.filter((l) => l.status === "UNPROVEN").length,
    notConfigured: ordered.filter((l) => l.status === "NOT_CONFIGURED").length,
    tampered: ordered.filter((l) => l.status === "CHEAT" || l.status === "TAMPERED").length,
  };
}

export function evaluateGate(
  repo: string,
  live: LiveGateInput,
  opts: GateMatrixOptions,
): GateDecision {
  const currentCandidate = captureCandidate(repo);
  const layers: GateLayer[] = [];
  const requireSet = new Set((opts.require ?? []).map((s) => s.trim()).filter(Boolean));

  layers.push(...buildTestsLayers(live, opts));
  layers.push(buildIntegrityLayer(live));
  appendCandidateLayer(layers, repo, live, currentCandidate);
  appendSignatureLayer(layers, live, opts);
  appendSealedLayers(layers, repo, currentCandidate, opts);

  const ordered = orderLayers(layers);
  const decision = decideGate(ordered, opts, requireSet);
  return {
    verdict: decision.verdict,
    exitCode: decision.exitCode,
    layers: ordered,
    reasons: decision.reasons,
    summary: summarizeGate(ordered),
  };
}

/** The matrix box (existing project UI style). */
export function renderGateMatrix(decision: GateDecision): string {
  const line = (label: string, l: GateLayer | undefined) => {
    if (!l) return "";
    const mark =
      l.status === "PASS" ? "✓" : l.status === "FAIL" || l.status === "BLOCKED" ? "✗" : l.status === "CHEAT" ? "✗" : l.status === "UNPROVEN" ? "?" : "—";
    return `${mark} ${label.padEnd(16)} ${l.status}${l.detail ? ` · ${l.detail}` : ""}`;
  };
  const rows: string[] = [];
  for (const l of decision.layers) {
    const label = l.label.padEnd(16);
    const mark =
      l.status === "PASS" ? "✓" : l.status === "FAIL" || l.status === "BLOCKED" || l.status === "CHEAT" ? "✗" : l.status === "UNPROVEN" ? "?" : "—";
    rows.push(`${mark} ${label} ${l.status}${l.detail ? ` · ${l.detail}` : ""}`);
  }
  void line;
  const vColor = decision.verdict === "VERIFIED" ? "\x1b[32m" : decision.verdict === "CHEAT" || decision.verdict === "BLOCKED" ? "\x1b[31m" : decision.verdict === "FAILED" ? "\x1b[31m" : "\x1b[33m";
  const reset = "\x1b[39m\x1b[22m";
  rows.push("".padEnd(44, "─"));
  rows.push(`${vColor}\x1b[1mVERDICT: ${decision.verdict}\x1b[22m${reset}`);
  return redactText(rows.join("\n"));
}
