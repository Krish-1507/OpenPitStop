import {
  CATEGORY_LABELS,
  CATEGORY_WEIGHTS,
  type AuditCategory,
  type AuditFinding,
  type AuditMode,
  type CategoryScore,
  type EngineeringScore,
  type FindingConfidence,
  type ScoreDeduction,
} from "./types.js";

/**
 * audit/score.ts — transparent, weighted Engineering Quality Score.
 *
 * Every point deducted is listed with the finding that caused it. Categories
 * that were not measured are excluded and the remaining weights are
 * re-normalised, so a quick audit is never punished for the depths it did not
 * attempt. Unproven findings deduct almost nothing.
 */

const BASE_POINTS: Record<string, number> = { critical: 30, high: 18, medium: 9, low: 3 };
const CONFIRMATION_FACTOR: Record<string, number> = { confirmed: 1, potential: 0.7, unproven: 0.3 };
const CONFIDENCE_FACTOR: Record<string, number> = { high: 1, medium: 0.85, low: 0.65 };
const CAPS: { severity: "critical" | "high"; value: number; reason: string }[] = [
  {
    severity: "critical",
    value: 79,
    reason: "A confirmed critical finding caps the overall score below 80 regardless of category averages.",
  },
  {
    severity: "high",
    value: 89,
    reason: "A confirmed high-severity finding caps the overall score below 90 regardless of category averages.",
  },
];
const DECAY = [1, 0.75, 0.55, 0.4, 0.3, 0.25, 0.2];

export interface ScoreInput {
  findings: AuditFinding[];
  measured: AuditCategory[];
  mode: AuditMode;
  categoryNotes?: Partial<Record<AuditCategory, string>>;
  parseFailures?: number;
  /** Share of indexed files in languages without a full parser or call graph. */
  unsupportedShare?: number;
  /** 0..0.35 extra uncertainty from skipped, unreadable or truncated evidence. */
  incompletePenalty?: number;
  /** Indexed source files. Zero is an explicit not-scored state, not 100/100. */
  sourceFiles?: number;
}

export function scoreFindings(input: ScoreInput): EngineeringScore {
  const active = input.findings.filter((finding) => finding.lifecycle !== "suppressed" && finding.lifecycle !== "resolved");
  const deductions: ScoreDeduction[] = [];
  const byCategory = new Map<AuditCategory, AuditFinding[]>();
  collectDeductions(active, byCategory, deductions);

  const weightTotal = input.measured.reduce((sum, category) => sum + (CATEGORY_WEIGHTS[category] ?? 0), 0);
  const categoryScores = buildCategoryScores(byCategory, input, deductions);

  for (const finding of active) {
    finding.deduction = findDeduction(deductions, finding.id)?.points ?? 0;
  }

  const measuredScores = categoryScores.filter((category) => category.measured);
  if ((input.sourceFiles ?? 1) === 0 || weightTotal === 0) {
    return notScoredResult(active, categoryScores, weightTotal, input.sourceFiles);
  }
  const weighted = round(
    measuredScores.reduce((sum, category) => sum + (category.score ?? 0) * category.weight, 0) / weightTotal,
  );
  const cap = resolveCap(active);
  const overall = cap ? Math.min(weighted, cap.value) : weighted;
  const confirmed = active.filter((finding) => finding.confirmation === "confirmed");
  const uncertain = active.filter((finding) => finding.confirmation !== "confirmed");
  const uncertainShare = computeUncertainShare(active, uncertain);
  const { confidence, band } = computeConfidence(input, uncertainShare);

  return {
    overall,
    scored: true,
    measuredWeight: weightTotal,
    categories: categoryScores,
    deductions,
    confidence,
    band,
    ...(cap ? { cap: { value: cap.value, reason: cap.reason } } : {}),
    summary: buildSummary(overall, measuredScores.length, weightTotal, active, confirmed, uncertain, Boolean(cap)),
  };
}

function collectDeductions(
  active: AuditFinding[],
  byCategory: Map<AuditCategory, AuditFinding[]>,
  deductions: ScoreDeduction[],
): void {
  for (const finding of active) {
    const list = byCategory.get(finding.category) ?? [];
    list.push(finding);
    byCategory.set(finding.category, list);
    deductions.push({
      findingId: finding.id,
      rule: finding.rule,
      category: finding.category,
      severity: finding.severity,
      rawPoints: rawFor(finding),
      points: 0,
      reason: finding.title,
    });
  }
}

function findDeduction(deductions: ScoreDeduction[], findingId: string): ScoreDeduction | undefined {
  return deductions.find((entry) => entry.findingId === findingId);
}

function buildCategoryScores(
  byCategory: Map<AuditCategory, AuditFinding[]>,
  input: ScoreInput,
  deductions: ScoreDeduction[],
): CategoryScore[] {
  const categoryScores: CategoryScore[] = [];
  for (const category of Object.keys(CATEGORY_WEIGHTS) as AuditCategory[]) {
    const measured = input.measured.includes(category);
    const weight = CATEGORY_WEIGHTS[category] ?? 0;
    const categoryFindings = byCategory.get(category) ?? [];
    let applied = 0;
    if (measured && categoryFindings.length > 0) {
      const sorted = [...categoryFindings].sort((a, b) => rawFor(b) - rawFor(a));
      for (const [index, finding] of sorted.entries()) {
        const raw = rawFor(finding);
        const points = round(raw * (DECAY[Math.min(index, DECAY.length - 1)] ?? 0.2));
        const record = findDeduction(deductions, finding.id);
        if (record) record.points = points;
        applied += points;
      }
    }
    applied = Math.min(100, round(applied));
    categoryScores.push({
      category,
      label: CATEGORY_LABELS[category],
      weight,
      measured,
      score: measured ? round(100 - applied) : 0,
      deductionTotal: applied,
      findingCount: categoryFindings.length,
      ...(input.categoryNotes?.[category] ? { note: input.categoryNotes[category] } : {}),
    });
  }
  return categoryScores;
}

function notScoredResult(
  active: AuditFinding[],
  categoryScores: CategoryScore[],
  weightTotal: number,
  sourceFiles: number | undefined,
): EngineeringScore {
  const why = (sourceFiles ?? 1) === 0 ? "no auditable source files were indexed" : "no scoring category was measurable";
  for (const finding of active) finding.deduction = 0;
  return {
    overall: null,
    scored: false,
    measuredWeight: weightTotal,
    categories: categoryScores.map((category) => ({ ...category, score: null })),
    deductions: [],
    confidence: "none",
    band: "not scored",
    summary: "Not scored: " + why + ". A 100/100 result would be invented.",
  };
}

function resolveCap(active: AuditFinding[]): { value: number; reason: string } | undefined {
  const severityCap = CAPS.find((entry) =>
    active.some((finding) => finding.confirmation === "confirmed" && finding.severity === entry.severity),
  );
  // A missing test suite is not a nine-point style deduction. It means the
  // repository's main regression signal is absent, so category averages cannot
  // support a high overall grade no matter how tidy the source looks.
  const noTests = active.some((finding) => finding.rule === "no-tests" && finding.confirmation === "confirmed");
  if (!noTests) return severityCap;
  return {
    value: Math.min(50, severityCap?.value ?? 100),
    reason:
      "A confirmed no-tests finding caps the overall score at 50: structural quality without a test suite is unverified.",
  };
}

function computeUncertainShare(active: AuditFinding[], uncertain: AuditFinding[]): number {
  if (active.length === 0) return 0;
  return (
    uncertain.reduce((sum, finding) => sum + finding.deduction, 0) /
    Math.max(1, active.reduce((sum, finding) => sum + finding.deduction, 0))
  );
}

function computeConfidence(
  input: ScoreInput,
  uncertainShare: number,
): { confidence: FindingConfidence; band: string } {
  const parsePenalty = (input.parseFailures ?? 0) > 0 ? 0.15 : 0;
  const unsupportedPenalty = Math.min(0.35, Math.max(0, input.unsupportedShare ?? 0) * 0.5);
  const incompletePenalty = Math.min(0.35, Math.max(0, input.incompletePenalty ?? 0));
  const uncertainty = uncertainShare + parsePenalty + unsupportedPenalty + incompletePenalty;
  const confidence: FindingConfidence =
    input.mode === "quick" || uncertainty >= 0.45 ? "low" : uncertainty >= 0.2 ? "medium" : "high";
  const band =
    "±" +
    Math.max(
      2,
      Math.round(
        3 +
          uncertainShare * 10 +
          parsePenalty * 20 +
          unsupportedPenalty * 20 +
          incompletePenalty * 20 +
          (input.mode === "quick" ? 2 : 0),
      ),
    );
  return { confidence, band };
}

function buildSummary(
  overall: number,
  measuredCount: number,
  weightTotal: number,
  active: AuditFinding[],
  confirmed: AuditFinding[],
  uncertain: AuditFinding[],
  hasCap: boolean,
): string {
  return (
    "Overall " +
    overall +
    "/100 (" +
    grade(overall) +
    ") from " +
    measuredCount +
    " measured categories (" +
    Math.round(weightTotal) +
    "/100 weight)" +
    (hasCap ? " (score cap applied)" : "") +
    " and " +
    active.length +
    " active findings; " +
    confirmed.length +
    " confirmed, " +
    uncertain.length +
    " potential/unproven. Relative to this repository, scope and rule set, not a cross-repository grade."
  );
}

function rawFor(finding: AuditFinding): number {
  const base = BASE_POINTS[finding.severity] ?? 1;
  return round(
    base *
      (CONFIRMATION_FACTOR[finding.confirmation] ?? 1) *
      (CONFIDENCE_FACTOR[finding.confidence] ?? 1),
  );
}

export function grade(score: number): string {
  if (score >= 95) return "excellent";
  if (score >= 80) return "strong";
  if (score >= 70) return "fair";
  if (score >= 60) return "weak";
  return "critical";
}

function round(value: number): number {
  return Math.round(value * 10) / 10;
}
