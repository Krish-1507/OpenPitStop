import type { ScanResult } from "../analyzers/types.js";

/**
 * score.ts — the OpenPitStop Score.
 *
 * Every scan collapses into a single 0–100 health score, weighted across the
 * categories that actually ran (skipped categories are excluded and the weights
 * renormalized, so a missing jscpd never silently tanks the number). The score
 * powers the box's headline line, the verify Δ, the report, and the README
 * badge.
 */

export interface CategoryScore {
  key: string;
  label: string;
  /** 0..100 category health. */
  score: number;
  /** Relative weight used in the weighted average. */
  weight: number;
  status: "ok" | "skipped";
  note?: string;
}

export interface ScoreCap {
  value: number;
  reasons: string[];
}

export interface ScoreResult {
  /** 0..100 composite (0 if no category could run). */
  score: number;
  /** A+ .. F from score. */
  grade: string;
  categories: CategoryScore[];
  /** Categories that actually ran and counted. */
  analyzed: number;
  /** Total categories the model knows about, including skipped ones. */
  total: number;
  /** Set when a missing required measurement limits the headline. */
  cap?: ScoreCap;
}

const GRADE_BANDS: [number, string][] = [
  [95, "A+"], [90, "A"], [85, "A-"], [80, "B+"], [75, "B"], [70, "B-"],
  [65, "C+"], [60, "C"], [55, "C-"], [50, "D"], [0, "F"],
];

export function gradeOf(score: number): string {
  for (const [min, g] of GRADE_BANDS) if (score >= min) return g;
  return "F";
}

/** Hex color for the SVG badge segment. */
export function gradeHex(grade: string): string {
  switch (grade[0]) {
    case "A": return "#4CAF50";
    case "B": return "#8BC34A";
    case "C": return "#FFC107";
    case "D": return "#FF9800";
    default: return "#E53935";
  }
}

/** Terminal/Light color name for the grade (MetricLine.color). */
export function gradeColor(grade: string): "green" | "yellow" | "red" {
  switch (grade[0]) {
    case "A": return "green";
    case "B":
    case "C": return "yellow";
    default: return "red";
  }
}

const sevPenalty = (sev: string): number => {
  switch (sev) {
    case "critical": return 25;
    case "high": return 12;
    case "medium": return 5;
    case "low": return 2;
    case "warning": return 2;
    default: return 3;
  }
};

const clamp = (n: number): number => Math.max(0, Math.min(100, Math.round(n)));

export function penalty100(issues: { severity: string }[]): number {
  let sum = 0;
  for (const i of issues) sum += sevPenalty(i.severity);
  return clamp(100 - sum);
}

function skippedCategory(
  key: string,
  label: string,
  weight: number,
  status: string,
  note?: string,
): CategoryScore {
  return {
    key,
    label,
    weight,
    score: 0,
    status: "skipped",
    note: note ?? (status === "error" ? "analyzer failed" : "not measured"),
  };
}

export function scoreCategories(r: ScanResult): CategoryScore[] {
  return [
    securityCategory(r),
    testsCategory(r),
    verificationCategory(r),
    graphCategory(r),
    duplicationCategory(r),
    perfCategory(r),
    accessibilityCategory(r),
    reliabilityCategory(r),
    devexCategory(r),
    ledgerCategory(r),
  ].filter((category): category is CategoryScore => category !== null);
}

function securityCategory(r: ScanResult): CategoryScore | null {
  const sec = r.security;
  if (!sec) return null;
  if (sec.status !== "ok") return skippedCategory("security", "Security", 22, sec.status, sec.note);
  return { key: "security", label: "Security", weight: 22, score: penalty100(sec.issues), status: "ok" };
}

function testsCategory(r: ScanResult): CategoryScore | null {
  const t = r.tests;
  if (!t) return null;
  if (t.status !== "ok") return skippedCategory("tests", "Tests", 20, t.status, t.note);
  return {
    key: "tests",
    label: "Tests",
    weight: 20,
    score: testScore(t),
    status: "ok",
    ...(t.total === 0 ? { note: "test runner reported zero tests" } : {}),
  };
}

function testScore(t: NonNullable<ScanResult["tests"]>): number {
  // A runner with no tests is a gap, not a neutral pass. The cap below
  // makes the absent regression signal visible in the headline too.
  if (t.total === 0) return 50;
  let s = Math.round((100 * t.passed) / t.total);
  // Broken tests cap the score regardless of pass ratio — a red suite is red.
  if (t.failed > 0) s = Math.min(s, 50);
  if (t.coverage != null) s += t.coverage >= 80 ? 10 : t.coverage >= 60 ? 5 : 0;
  return clamp(s);
}

function verificationCategory(r: ScanResult): CategoryScore | null {
  const v = r.verification;
  if (!v) return null;
  const layers = v.layers.filter(
    (layer) => layer.kind === "typecheck" || layer.kind === "lint" || layer.kind === "build",
  );
  const ran = layers.filter((layer) => layer.status !== "SKIPPED");
  if (ran.length === 0) {
    return skippedCategory("verification", "Verification", 15, "skipped", "no verification layer configured");
  }
  const failed = ran.filter((layer) => layer.status === "FAIL");
  return {
    key: "verification",
    label: "Verification",
    weight: 15,
    score: clamp(100 - failed.length * 35),
    status: "ok",
    note: verificationNote(ran, failed),
  };
}

function verificationNote(
  ran: NonNullable<ScanResult["verification"]>["layers"],
  failed: NonNullable<ScanResult["verification"]>["layers"],
): string {
  if (failed.length === 0) return `${ran.length} configured check(s) passed`;
  const summary = failed[0]?.diagnosis?.summary;
  return `${failed.map((layer) => layer.kind).join(", ")} failed${summary ? `: ${summary}` : ""}`;
}

function graphCategory(r: ScanResult): CategoryScore | null {
  const dg = r.dependencyGraph;
  if (!dg) return null;
  if (dg.status !== "ok") return skippedCategory("graph", "Dependency graph", 10, dg.status, dg.note);
  return {
    key: "graph",
    label: "Dependency graph",
    weight: 10,
    score: clamp(100 - dg.circular.length * 15 - dg.orphans.length),
    status: "ok",
  };
}

function duplicationCategory(r: ScanResult): CategoryScore | null {
  const dup = r.duplication;
  if (!dup) return null;
  if (dup.status !== "ok") return skippedCategory("duplication", "Duplication", 10, dup.status, dup.note);
  return { key: "duplication", label: "Duplication", weight: 10, score: clamp(100 - dup.cloneCount * 8), status: "ok" };
}

function perfCategory(r: ScanResult): CategoryScore | null {
  const p = r.perf;
  if (!p) return null;
  if (p.status !== "ok") return skippedCategory("perf", "Performance", 10, p.status, p.note);
  return { key: "perf", label: "Performance", weight: 10, score: perfScore(p), status: "ok" };
}

function perfScore(p: NonNullable<ScanResult["perf"]>): number {
  let s = 80;
  if (p.buildTimeMs != null) {
    s = p.buildTimeMs < 10_000 ? 100 : p.buildTimeMs < 30_000 ? 80 : p.buildTimeMs < 60_000 ? 60 : 40;
  }
  if (p.bundleSizeBytes != null && p.bundleSizeBytes > 512 * 1024) s -= 20;
  return clamp(s);
}

function accessibilityCategory(r: ScanResult): CategoryScore | null {
  const a = r.accessibility;
  if (!a) return null;
  if (a.status !== "ok") return skippedCategory("a11y", "Accessibility", 10, a.status, a.note);
  return { key: "a11y", label: "Accessibility", weight: 10, score: penalty100(a.issues), status: "ok" };
}

function reliabilityCategory(r: ScanResult): CategoryScore | null {
  const rel = r.reliability;
  if (!rel) return null;
  if (rel.status !== "ok") return skippedCategory("reliability", "Reliability", 8, rel.status, rel.note);
  return {
    key: "reliability",
    label: "Reliability",
    weight: 8,
    score: clamp(100 - rel.flakyTests.length * 15 - rel.raceSmells.length * 8),
    status: "ok",
  };
}

function devexCategory(r: ScanResult): CategoryScore | null {
  const dx = r.devex;
  if (!dx) return null;
  if (dx.status !== "ok") return skippedCategory("devex", "DevEx", 5, dx.status, dx.note);
  return {
    key: "devex",
    label: "DevEx",
    weight: 5,
    score: clamp(100 - dx.unusedExports.length * 3 - dx.duplicateFunctions.length * 5),
    status: "ok",
  };
}

function ledgerCategory(r: ScanResult): CategoryScore | null {
  const lg = r.ledger;
  if (!lg) return null;
  if (lg.status !== "ok") return skippedCategory("ledger", "Ledger idempotency", 5, lg.status, lg.note);
  const charged = lg.evidence.filter((e) => e.doubleCharged).length;
  return {
    key: "ledger",
    label: "Ledger idempotency",
    weight: 5,
    score: charged > 0 ? 0 : 100,
    status: "ok",
  };
}

export interface ScoreOptions {
  /** Integrity-gate penalty (25 for confirmed cheat, 10 for suspicious). */
  integrityPenalty?: number;
}

export function computeScore(r: ScanResult, opts: ScoreOptions = {}): ScoreResult {
  const categories = scoreCategories(r);
  const included = categories.filter((c) => c.status === "ok");
  const totalWeight = included.reduce((s, c) => s + c.weight, 0);
  let score = 0;
  if (totalWeight > 0) {
    score = included.reduce((s, c) => s + c.score * c.weight, 0) / totalWeight;
  }

  const { reasons, capValue } = computeCap(r);
  if (opts.integrityPenalty) score -= opts.integrityPenalty;
  score = Math.max(0, Math.min(capValue, Math.round(score)));
  const cap = capValue < 100 ? { value: capValue, reasons } : undefined;
  return {
    score,
    grade: gradeOf(score),
    categories,
    analyzed: included.length,
    total: categories.length,
    ...(cap ? { cap } : {}),
  };
}

function computeCap(r: ScanResult): { reasons: string[]; capValue: number } {
  // Skipped categories used to disappear into a re-normalised average. That
  // made a repository with no tests, no security audit and no accessibility
  // check look like 100/100 if the few categories that ran were clean. Unknown
  // is not a pass: cap the headline when a required signal is absent, and say
  // why on the same line.
  const reasons: string[] = [];
  let capValue = 100;
  const testsUnmeasured = !r.tests || r.tests.status !== "ok" || r.tests.total === 0;
  const securityUnmeasured = !r.security || r.security.status !== "ok";
  // Older or incomplete persisted records may omit the graph entirely. A missing
  // measurement is not a clean pass, so treat it exactly like a skipped graph.
  const graphUnmeasured = !r.dependencyGraph || r.dependencyGraph.status !== "ok";
  if (testsUnmeasured) {
    reasons.push(testsCapReason(r));
    capValue = Math.min(capValue, 59);
  }
  if (securityUnmeasured) {
    reasons.push(securityCapReason(r));
    capValue = Math.min(capValue, 69);
  }
  if (testsUnmeasured && securityUnmeasured) capValue = Math.min(capValue, 49);
  if (graphUnmeasured) {
    reasons.push(graphCapReason(r));
    capValue = Math.min(capValue, 79);
  }
  return { reasons, capValue };
}

function testsCapReason(r: ScanResult): string {
  return r.tests?.status === "ok"
    ? "no tests were discovered"
    : r.tests?.note
      ? `tests not measured: ${r.tests.note}`
      : `tests ${r.tests?.status ?? "not run"}`;
}

function securityCapReason(r: ScanResult): string {
  return r.security?.note ? `security not measured: ${r.security.note}` : `security ${r.security?.status ?? "not run"}`;
}

function graphCapReason(r: ScanResult): string {
  return r.dependencyGraph
    ? `dependency graph ${r.dependencyGraph.status}`
    : "dependency graph not measured (field absent)";
}

/** Shield-style SVG badge, single file, no external assets — README-ready. */
export function renderBadgeSvg(s: ScoreResult): string {
  const color = gradeHex(s.grade);
  const left = "PITSTOP";
  const right = `${s.score}/100 ${s.grade}`;
  const wLeft = Math.round(left.length * 7.4 + 14);
  const wRight = Math.round(right.length * 7.4 + 14);
  const w = wLeft + wRight;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="OpenPitStop score ${s.score}/100 (${s.grade})">
  <linearGradient id="g" x1="0" y1="0" x2="1" y2="0">
    <stop offset="0%" stop-color="#5c5c5c" stop-opacity="0.95"/>
    <stop offset="100%" stop-color="#3a3a3a" stop-opacity="0.95"/>
  </linearGradient>
  <rect width="${w}" height="20" rx="3" fill="url(#g)"/>
  <rect x="${wLeft}" width="${wRight}" height="20" fill="${color}"/>
  <g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">
    <text x="${wLeft / 2}" y="14">${left}</text>
    <text x="${wLeft + wRight / 2}" y="14">${right}</text>
  </g>
</svg>`;
}