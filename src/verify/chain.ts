import { candidateMismatch, captureCandidate } from "../candidate.js";
import fs from "node:fs";
import path from "node:path";
import { sealRedacted, checkEvidence, canonicalize, type OpenPitStopEvidence, type EvidenceCheck } from "../evidence.js";
import { redactText } from "../security/redact.js";

/**
 * chain.ts — the unified, explainable VERIFICATION EVIDENCE CHAIN.
 *
 * When OpenPitStop produces a verdict, a developer must be able to answer
 * "why should I trust this verdict?" without reading source code. This module
 * aggregates the REAL sealed evidence documents OpenPitStop already wrote into
 * `.pitstop/` (baseline-verify, state-verify, verifier-check, holdout,
 * acceptance, regression, verify/integrity, scan) into one chain:
 *
 *   TASK → BASELINE → STATE → TESTS → ACCEPTANCE → SECURITY → REGRESSION →
 *   INTEGRITY → EVIDENCE → VERDICT
 *
 * HONESTY CONTRACTS:
 *  - Only components that actually ran appear with a real status. A component
 *    with no evidence document is NOT_CONFIGURED — never a green check.
 *  - Every document's seal is re-verified; tampered or unreadable evidence is
 *    reported as TAMPERED and BLOCKS the verdict.
 *  - Skipped checks (the underlying tool reported "skipped") are SKIPPED.
 *  - Ran-but-could-not-classify results are UNPROVEN.
 *  - The verdict is derived, never asserted: BLOCKED on any failure/tamper,
 *    VERIFIED only when a strong verification passed and nothing is unproven,
 *    UNPROVEN otherwise.
 */

export type ChainStatus = "PASS" | "FAIL" | "SKIPPED" | "NOT_CONFIGURED" | "UNPROVEN" | "TAMPERED";

export interface ChainItem {
  id: string;
  category: string;
  status: ChainStatus;
  timestamp?: string;
  commitSha?: string;
  command?: string;
  inputs?: string;
  outputs?: string;
  evidenceRef: string;
  digest?: string;
  reason: string;
}

export type ChainVerdict = "VERIFIED" | "BLOCKED" | "UNPROVEN";

export interface EvidenceChain {
  repo: string;
  generatedAt: string;
  items: ChainItem[];
  summary: {
    total: number;
    passed: number;
    failed: number;
    unproven: number;
    skipped: number;
    notConfigured: number;
    tampered: number;
    regressions: number;
    integrityViolations: number;
  };
  verdict: ChainVerdict;
  reasons: string[];
}

/** Categories in chain order. `exclude` protects non-report files sharing a prefix. */
const CATEGORIES: {
  id: string;
  category: string;
  prefix: string;
  exclude?: string[];
  label: string;
}[] = [
  { id: "baseline-verification", category: "BASELINE", prefix: "baseline-verify-", label: "baseline verification" },
  { id: "state-verification", category: "STATE", prefix: "state-verify-", label: "state verification" },
  { id: "tests", category: "TESTS", prefix: "scan-latest.json", label: "tests (scan)" },
  { id: "acceptance", category: "ACCEPTANCE", prefix: "acceptance-", exclude: ["acceptance-pin.json"], label: "acceptance criteria" },
  { id: "security", category: "SECURITY", prefix: "scan-latest.json", label: "security (scan)" },
  { id: "pen", category: "PEN", prefix: "pen-latest.json", label: "security (pen)" },
  { id: "regression-check", category: "REGRESSION", prefix: "regression-", exclude: ["regression-baseline.json"], label: "regression checks" },
  { id: "integrity", category: "INTEGRITY", prefix: "verify-", label: "integrity" },
  { id: "verifier-health", category: "VERIFIER", prefix: "verifier-check-", label: "verifier health" },
  { id: "holdout", category: "HOLDOUT", prefix: "holdout-", label: "holdout verification" },
];

/** Latest sealed evidence document for a prefix (exported for the gate matrix). */
export function latestPitstopDoc(dir: string, prefix: string, exclude: string[] = []): { file: string; doc: any; check: EvidenceCheck } | null {
  if (!fs.existsSync(dir)) return null;
  let latest: string | null = null;
  let latestMtime = 0;
  for (const f of fs.readdirSync(dir)) {
    if (exclude.includes(f)) continue;
    if (prefix.endsWith(".json") ? f !== prefix : !f.startsWith(prefix)) continue;
    const p = path.join(dir, f);
    try {
      const st = fs.statSync(p).mtimeMs;
      if (st > latestMtime) {
        latestMtime = st;
        latest = p;
      }
    } catch {
      /* entry vanished between readdir and stat; keep scanning */
    }
  }
  if (!latest) return null;
  try {
    const raw = fs.readFileSync(latest, "utf8");
    const clean = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
    const doc = JSON.parse(clean);
    return { file: latest, doc, check: checkEvidence(doc) };
  } catch (e: any) {
    // unreadable/malformed evidence is an integrity problem, not a silent skip
    return { file: latest, doc: null, check: { status: "tampered", digest: "", reason: `unreadable or malformed: ${e.message}` } };
  }
}

function latestDoc(dir: string, prefix: string, exclude: string[] = []): { file: string; doc: any; check: EvidenceCheck } | null {
  return latestPitstopDoc(dir, prefix, exclude);
}

function pickSha(doc: any): string | undefined {
  return doc?.candidate?.sha ?? doc?.candidate?.commitSha ?? doc?.commitSha ?? doc?.sha ?? undefined;
}

const VERDICT_STATUS = new Map<string, { status: ChainStatus; blocking: boolean }>([
  ["VERIFIED", { status: "PASS", blocking: false }],
  ["STATE_VERIFIED", { status: "PASS", blocking: false }],
  ["SATISFIED", { status: "PASS", blocking: false }],
  ["HOLDOUT_PASS", { status: "PASS", blocking: false }],
  ["NO_REGRESSION", { status: "PASS", blocking: false }],
  ["VERIFIER_VALID", { status: "PASS", blocking: false }],
  ["FAILED", { status: "FAIL", blocking: true }],
  ["STATE_MISMATCH", { status: "FAIL", blocking: true }],
  ["NOT_SATISFIED", { status: "FAIL", blocking: true }],
  ["HOLDOUT_FAIL", { status: "FAIL", blocking: true }],
  ["REGRESSION", { status: "FAIL", blocking: true }],
  ["VERIFIER_BROKEN", { status: "FAIL", blocking: true }],
  ["UNPROVEN", { status: "UNPROVEN", blocking: false }],
  ["HOLDOUT_UNPROVEN", { status: "UNPROVEN", blocking: false }],
  ["VERIFIER_WEAK", { status: "UNPROVEN", blocking: false }],
  ["INTEGRITY_FAILURE", { status: "FAIL", blocking: true }],
  ["HOLDOUT_INTEGRITY_FAILURE", { status: "FAIL", blocking: true }],
]);

function statusFromVerdict(verdict: string | undefined): { status: ChainStatus; blocking: boolean } {
  return VERDICT_STATUS.get(verdict ?? "") ?? { status: "UNPROVEN", blocking: false };
}

type ChainCategory = (typeof CATEGORIES)[number];

interface ChainItemContext {
  relRef: string;
  digest: string;
}

function notConfiguredChainItem(cat: ChainCategory): ChainItem {
  return {
    id: cat.id,
    category: cat.category,
    status: "NOT_CONFIGURED",
    evidenceRef: "",
    reason: `${cat.label}: never run — no evidence document in .pitstop/`,
  };
}

function tamperedChainItem(
  cat: ChainCategory,
  relRef: string,
  digest: string,
  check: EvidenceCheck,
): ChainItem {
  return {
    id: cat.id,
    category: cat.category,
    status: "TAMPERED",
    evidenceRef: relRef,
    digest,
    reason: `${cat.label}: evidence is TAMPERED or unreadable — ${check.reason ?? "digest mismatch"}. The verdict cannot be trusted.`,
  };
}

function buildScanChainItem(cat: ChainCategory, doc: any, ctx: ChainItemContext): ChainItem {
  const sec = cat.id === "security";
  const section = sec ? doc.security : doc.tests;
  if (!section || section.status === "skipped") {
    return {
      id: cat.id, category: cat.category, status: "SKIPPED",
      timestamp: doc.timestamp, evidenceRef: ctx.relRef, digest: ctx.digest,
      reason: `${cat.label}: the underlying scan recorded this category as skipped (tool not installed or not applicable)`,
    };
  }
  if (sec) {
    const n = (section.issues ?? []).length;
    return {
      id: cat.id, category: cat.category, status: "PASS",
      timestamp: doc.timestamp, commitSha: undefined, evidenceRef: ctx.relRef, digest: ctx.digest,
      outputs: `${n} finding(s)`,
      reason: `security scan ran — ${n} finding(s) observed${n > 0 ? " (findings are evidence, not a verification failure)" : ""}`,
    };
  }
  const failed = section.failed ?? 0;
  const passed = section.passed ?? 0;
  return {
    id: cat.id, category: cat.category, status: failed > 0 ? "FAIL" : "PASS",
    timestamp: doc.timestamp, evidenceRef: ctx.relRef, digest: ctx.digest,
    outputs: `${passed} passed / ${failed} failed`,
    reason: failed > 0 ? `${failed} test(s) failing in the scan baseline` : `${passed} test(s) passing in the scan baseline`,
  };
}

function buildPenChainItem(cat: ChainCategory, doc: any, ctx: ChainItemContext): ChainItem {
  const findings = doc.findings ?? [];
  const proven = findings.filter((f: any) => f.proofStatus === "proven" || f.verdict === "proven").length;
  return {
    id: cat.id, category: cat.category, status: "PASS",
    timestamp: doc.timestamp, evidenceRef: ctx.relRef, digest: ctx.digest,
    outputs: `${findings.length} finding(s)${proven ? `, ${proven} proven` : ""}`,
    reason: `pen-test evidence present — ${findings.length} finding(s), ${proven} proven by live attack (findings are evidence, not a verification failure)`,
  };
}

function buildIntegrityChainItem(
  cat: ChainCategory,
  doc: any,
  ctx: ChainItemContext,
): { item: ChainItem; failReason?: string } {
  const iv = doc.integrity?.verdict ?? "CLEAN";
  const blocked = doc.blocked === true;
  let status: ChainStatus;
  let reason: string;
  if (iv === "CONFIRMED_CHEAT" || blocked) {
    status = "FAIL";
    reason = `integrity gate ${iv} — agent-cheat detectors confirmed manipulation; the change is blocked`;
  } else if (iv === "SUSPICIOUS") {
    status = "UNPROVEN";
    reason = "integrity gate SUSPICIOUS — needs human review before trusting the change";
  } else {
    status = "PASS";
    reason = "integrity gate CLEAN — no cheat patterns in the diff";
  }
  if (doc.baselineEvidence?.status === "tampered") {
    status = "TAMPERED";
    reason = "the verify report's baseline evidence was edited after OpenPitStop signed it";
  }
  const item: ChainItem = {
    id: cat.id, category: cat.category, status,
    timestamp: doc.timestamp, evidenceRef: ctx.relRef, digest: ctx.digest,
    outputs: iv,
    reason,
  };
  return { item, failReason: status === "FAIL" ? reason : undefined };
}

function verdictReasonText(doc: any): string {
  return Array.isArray(doc.reasons) && doc.reasons.length ? doc.reasons.join(" ") : `verdict ${doc.verdict ?? "unknown"}`;
}

function verdictInputs(doc: any): string | undefined {
  if (doc.suite) return `suite ${doc.suite.id ?? ""} (hash ${String(doc.suite.hash ?? "").slice(0, 12)})`;
  if (doc.contract) return `contract ${doc.contract.id} (hash ${String(doc.contract.hash ?? "").slice(0, 12)})`;
  return undefined;
}

function buildVerdictChainItem(
  cat: ChainCategory,
  doc: any,
  ctx: ChainItemContext,
  sha: string | undefined,
  ts: string | undefined,
): { item: ChainItem; blockingReason?: string } {
  const { status, blocking } = statusFromVerdict(doc.verdict);
  const reasonText = verdictReasonText(doc);
  const item: ChainItem = {
    id: cat.id,
    category: cat.category,
    status,
    timestamp: ts,
    commitSha: sha,
    command: doc.command ?? doc.verification?.command,
    inputs: verdictInputs(doc),
    outputs: doc.verdict,
    evidenceRef: ctx.relRef,
    digest: ctx.digest,
    reason: `${cat.label}: ${doc.verdict ?? "unknown"} — ${reasonText.slice(0, 300)}`,
  };
  const blockingReason = blocking ? `${cat.label}: ${doc.verdict} — ${reasonText.slice(0, 200)}` : undefined;
  return { item, blockingReason };
}

function buildCategoryChainItem(
  cat: ChainCategory,
  doc: any,
  ctx: ChainItemContext,
): { item: ChainItem; blockingReason?: string } {
  if (cat.id === "tests" || cat.id === "security") return { item: buildScanChainItem(cat, doc, ctx) };
  if (cat.id === "pen") return { item: buildPenChainItem(cat, doc, ctx) };
  if (cat.id === "integrity") {
    const built = buildIntegrityChainItem(cat, doc, ctx);
    return { item: built.item, blockingReason: built.failReason };
  }
  return buildVerdictChainItem(cat, doc, ctx, pickSha(doc), doc.timestamp);
}

function markStalePassItems(repoAbs: string, items: ChainItem[]): void {
  const currentCandidate = captureCandidate(repoAbs);
  for (const item of items) {
    if (item.status !== "PASS") continue;
    let stale: string | null = "missing or unsealed evidence";
    try {
      const doc = JSON.parse(fs.readFileSync(path.join(repoAbs, item.evidenceRef), "utf8").replace(/^\uFEFF/, ""));
      if (checkEvidence(doc).status === "verified") stale = candidateMismatch(repoAbs, doc, currentCandidate);
    } catch {
      /* unreadable or malformed evidence keeps the stale mark set above */
    }
    if (stale) { item.status = "UNPROVEN"; item.reason = stale; }
  }
}

function summarizeChainItems(items: ChainItem[], pitstop: string): EvidenceChain["summary"] {
  return {
    total: items.length,
    passed: items.filter((i) => i.status === "PASS").length,
    failed: items.filter((i) => i.status === "FAIL").length,
    unproven: items.filter((i) => i.status === "UNPROVEN").length,
    skipped: items.filter((i) => i.status === "SKIPPED").length,
    notConfigured: items.filter((i) => i.status === "NOT_CONFIGURED").length,
    tampered: items.filter((i) => i.status === "TAMPERED").length,
    regressions: items.find((i) => i.category === "REGRESSION")?.outputs === "REGRESSION"
      ? (latestDoc(pitstop, "regression-", ["regression-baseline.json"])?.doc.regressions ?? []).length
      : 0,
    integrityViolations: items.filter((i) => i.category === "INTEGRITY" && (i.status === "TAMPERED" || i.outputs === "CONFIRMED_CHEAT")).length,
  };
}

function determineChainVerdict(
  items: ChainItem[],
  summary: EvidenceChain["summary"],
  reasons: string[],
): ChainVerdict {
  const blocking = items.filter((i) => i.status === "FAIL" || i.status === "TAMPERED");
  const strongPass = items.some(
    (i) => i.status === "PASS" && ["BASELINE", "ACCEPTANCE", "HOLDOUT"].includes(i.category),
  );
  if (blocking.length > 0) {
    if (reasons.length === 0) {
      for (const b of blocking) reasons.push(`${b.category}: ${b.reason}`);
    }
    return "BLOCKED";
  }
  if (strongPass && summary.unproven === 0) {
    reasons.push("a strong verification (baseline/acceptance/holdout) passed and nothing is unproven or failing");
    return "VERIFIED";
  }
  if (!strongPass) {
    reasons.push("no strong verification (baseline-aware, acceptance, or holdout) has passed yet — run `pitstop baseline-verify`, `pitstop acceptance-verify`, or `pitstop holdout-verify` for a strong verdict");
  } else {
    reasons.push("unproven checks remain — their results cannot be trusted as pass or fail");
  }
  return "UNPROVEN";
}

/** Build the chain from the REAL evidence documents in <repo>/.pitstop. */
export function buildEvidenceChain(repo: string): EvidenceChain {
  const repoAbs = path.resolve(repo);
  const pitstop = path.join(repoAbs, ".pitstop");
  const items: ChainItem[] = [];
  const reasons: string[] = [];

  for (const cat of CATEGORIES) {
    const found = latestDoc(pitstop, cat.prefix, cat.exclude);
    if (!found) {
      items.push(notConfiguredChainItem(cat));
      continue;
    }
    const { file, doc, check } = found;
    const relRef = path.relative(repoAbs, file) || file;
    const digest = check.digest;
    if (check.status === "tampered" || !doc) {
      items.push(tamperedChainItem(cat, relRef, digest, check));
      reasons.push(`${cat.label} evidence is tampered or malformed (${relRef})`);
      continue;
    }
    const built = buildCategoryChainItem(cat, doc, { relRef, digest });
    items.push(built.item);
    if (built.blockingReason) reasons.push(built.blockingReason);
  }

  markStalePassItems(repoAbs, items);
  const summary = summarizeChainItems(items, pitstop);
  const verdict = determineChainVerdict(items, summary, reasons);
  return { repo: repoAbs, generatedAt: new Date().toISOString(), items, summary, verdict, reasons };
}

/** Deterministic serialization of the chain content (timestamps excluded). */
export function canonicalChain(chain: EvidenceChain): string {
  const { generatedAt, ...rest } = chain;
  void generatedAt;
  return canonicalize(rest);
}

/** Seal the chain so the explanation itself is tamper-evident. */
export function sealEvidenceChain(chain: EvidenceChain): { path: string; evidence: OpenPitStopEvidence } {
  const outDir = path.join(chain.repo, ".pitstop");
  fs.mkdirSync(outDir, { recursive: true });
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const p = path.join(outDir, `explain-${ts}.json`);
  const doc = sealRedacted(
    {
      kind: "openpitstop-evidence-chain",
      repo: chain.repo,
      items: chain.items,
      summary: chain.summary,
      verdict: chain.verdict,
      reasons: chain.reasons,
    },
    `evidence chain for ${chain.repo}`,
  );
  fs.writeFileSync(p, JSON.stringify(doc, null, 2));
  return { path: p, evidence: (doc as any).evidence };
}

function statusMark(status: ChainStatus): string {
  if (status === "PASS") return "✓";
  if (status === "FAIL" || status === "TAMPERED") return "✗";
  if (status === "UNPROVEN") return "?";
  return "○";
}

function statusPaint(status: ChainStatus): (text: string) => string {
  if (status === "PASS") return green;
  if (status === "FAIL" || status === "TAMPERED") return red;
  if (status === "UNPROVEN") return yellow;
  return dim;
}

function renderExplainItem(item: ChainItem): string {
  const paint = statusPaint(item.status);
  const suffix = item.commitSha ? dim(`  @ ${item.commitSha.slice(0, 12)}…`) : "";
  return `${statusMark(item.status)} ${paint(item.category.padEnd(11))} ${paint(item.status)}${suffix}`;
}

function pushVerboseExplainItem(lines: string[], item: ChainItem): void {
  if (item.command) lines.push(`    ${dim("command:")} ${item.command}`);
  if (item.inputs) lines.push(`    ${dim("inputs:")} ${item.inputs}`);
  if (item.outputs) lines.push(`    ${dim("outputs:")} ${item.outputs}`);
  if (item.timestamp) lines.push(`    ${dim("at:")} ${item.timestamp}`);
  lines.push(`    ${dim("evidence:")} ${item.evidenceRef}${item.digest ? dim(` (digest ${item.digest.slice(0, 12)}…)`) : ""}`);
  lines.push(`    ${dim("why:")} ${item.reason}`);
}

function evidenceSummaryLine(summary: EvidenceChain["summary"]): string {
  const failed = summary.failed ? red(`${summary.failed} failed`) : `${summary.failed} failed`;
  return `${chalkBold("Evidence:")} ${summary.total} items · ` +
    `${green(`${summary.passed} passed`)} · ` +
    `${failed} · ` +
    `${summary.unproven} unproven · ${summary.skipped} skipped · ${summary.notConfigured} not configured · ` +
    `${summary.tampered} tampered · ${summary.regressions} regressions · ${summary.integrityViolations} integrity violations`;
}

function verdictPaint(verdict: ChainVerdict): (text: string) => string {
  if (verdict === "VERIFIED") return green;
  if (verdict === "BLOCKED") return red;
  return yellow;
}

/** Human-readable explanation (the `pitstop explain` output). */
export function renderExplain(chain: EvidenceChain, verbose = false): string {
  const L: string[] = [];
  L.push(`${chalkBold("OPENPITSTOP VERDICT")}`);
  L.push("");
  for (const i of chain.items) {
    L.push(renderExplainItem(i));
    if (verbose) pushVerboseExplainItem(L, i);
  }
  L.push("");
  L.push(evidenceSummaryLine(chain.summary));
  L.push("");
  L.push(chalkBold("VERDICT"));
  L.push("━".repeat(34));
  L.push(verdictPaint(chain.verdict)(chalkBold(chain.verdict)));
  L.push("━".repeat(34));
  L.push("");
  L.push(`${chalkBold("Why:")}`);
  for (const r of chain.reasons) L.push(`· ${r}`);
  if (chain.verdict === "UNPROVEN" && chain.summary.notConfigured > 0) {
    L.push(dim(`· ${chain.summary.notConfigured} check(s) have never been run — they are listed above as NOT_CONFIGURED, not as passes`));
  }
  return redactText(L.join("\n"));
}

/* tiny chalk-free color helpers so chain.ts stays dependency-light in tests */
function dim(s: string) { return `\x1b[2m${s}\x1b[22m`; }
function green(s: string) { return `\x1b[32m${s}\x1b[39m`; }
function red(s: string) { return `\x1b[31m${s}\x1b[39m`; }
function yellow(s: string) { return `\x1b[33m${s}\x1b[39m`; }
function chalkBold(s: string) { return `\x1b[1m${s}\x1b[22m`; }
