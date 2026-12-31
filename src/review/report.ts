import type { CheckFinding, CheckReport, CheckSkipped } from "../checks/report.js";
import type { ChangedFile, WorkingTreeDiff } from "./gitDiff.js";

export type ReviewRiskLevel = "high" | "medium" | "low" | "unknown" | "none";

export interface ReviewFinding extends CheckFinding {
  onChangedLine: boolean;
}

export type ReviewCheckInput = Pick<CheckReport, "score" | "verification" | "skipped"> & {
  findings: Pick<CheckReport["findings"], "top" | "all">;
};

export interface ReviewReport {
  schemaVersion: 1;
  kind: "openpitstop-review";
  generatedAt: string;
  repo: string;
  baseRef: string;
  baseCommit: string;
  headCommit: string;
  headBranch: string | null;
  diff: {
    changedFiles: number;
    additions: number;
    deletions: number;
    files: ChangedFile[];
  };
  findings: {
    inChangedFiles: number;
    onChangedLines: number;
    omittedUnchangedFiles: number;
    bySeverity: Record<string, number>;
    items: ReviewFinding[];
  };
  checks: {
    mode: "quick";
    score: CheckReport["score"];
    verification: CheckReport["verification"];
    skipped: CheckSkipped[];
  };
  risk: {
    level: ReviewRiskLevel;
    reasons: string[];
  };
  recommendation: string;
  limits: string[];
  artifacts?: {
    jsonPath: string;
    markdownPath: string;
  };
  evidencePath?: string;
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "warning", "unknown"];

function severityRank(severity: string): number {
  const index = SEVERITY_ORDER.indexOf(severity.toLowerCase());
  return index === -1 ? SEVERITY_ORDER.length : index;
}

function normalizePath(file: string): string {
  return file.replace(/\\/g, "/").replace(/^\.\//, "");
}

function lineInChangedRange(line: number, ranges: Array<[number, number]>): boolean {
  return ranges.some(([start, end]) => line >= start && line <= end);
}

function reviewRisk(report: Pick<ReviewReport, "diff" | "findings" | "checks">): ReviewReport["risk"] {
  if (report.diff.changedFiles === 0) {
    return { level: "none", reasons: ["No changed files in the working tree against the base ref."] };
  }
  const onLineHigh = report.findings.items.filter((item) =>
    item.onChangedLine && ["critical", "high"].includes(item.severity)
  );
  if (onLineHigh.length > 0) {
    return {
      level: "high",
      reasons: [`${onLineHigh.length} critical/high finding(s) sit on added or modified lines.`],
    };
  }
  const onLine = report.findings.items.filter((item) => item.onChangedLine);
  if (onLine.length > 0) {
    return {
      level: "medium",
      reasons: [`${onLine.length} finding(s) sit on added or modified lines.`],
    };
  }
  const changedHigh = report.findings.items.filter((item) =>
    ["critical", "high"].includes(item.severity)
  );
  if (changedHigh.length > 0) {
    return {
      level: "medium",
      reasons: [`${changedHigh.length} critical/high finding(s) are in changed files but not on modified lines; they may be pre-existing.`],
    };
  }
  if (report.findings.inChangedFiles > 0) {
    return {
      level: "low",
      reasons: [`${report.findings.inChangedFiles} finding(s) are in changed files and not on modified lines.`],
    };
  }
  if (report.checks.skipped.some((entry) => /^security/i.test(entry.area))) {
    return {
      level: "unknown",
      reasons: ["Security checks were partially skipped, so no changed-file findings is not proof of safety."],
    };
  }
  return {
    level: "low",
    reasons: ["No findings were reported in changed files."],
  };
}

function recommendationFor(risk: ReviewReport["risk"]): string {
  switch (risk.level) {
    case "high":
      return "Resolve or justify the critical/high findings on added or modified lines before merging.";
    case "medium":
      return "Review the changed-line findings first, then confirm or fix the remaining changed-file findings.";
    case "unknown":
      return "Review the diff manually and run `pitstop check deep .`; a skipped security check is not evidence of absence.";
    case "none":
      return "No changed files to review.";
    default:
      return "No changed-line findings were reported; confirm the changed-file list is complete and let CI re-run the review.";
  }
}

export function buildReviewReport(input: {
  repo: string;
  diff: WorkingTreeDiff;
  check: ReviewCheckInput;
  generatedAt?: string;
}): ReviewReport {
  const files = new Map(input.diff.files.map((file) => [file.path, file]));
  const all = input.check.findings.all ?? input.check.findings.top;
  const items: ReviewFinding[] = [];
  const bySeverity: Record<string, number> = {};
  let omitted = 0;

  for (const finding of all) {
    if (!finding.file) {
      omitted++;
      continue;
    }
    const file = normalizePath(finding.file);
    const changed = files.get(file);
    if (!changed) {
      omitted++;
      continue;
    }
    const onChangedLine = Boolean(
      finding.line !== undefined && lineInChangedRange(finding.line, changed.changedLines),
    );
    items.push({ ...finding, file, onChangedLine });
    bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
  }

  items.sort((a, b) =>
    Number(b.onChangedLine) - Number(a.onChangedLine) ||
    (b.risk?.score ?? 0) - (a.risk?.score ?? 0) ||
    severityRank(a.severity) - severityRank(b.severity) ||
    (a.file ?? "").localeCompare(b.file ?? "") ||
    (a.line ?? 0) - (b.line ?? 0),
  );

  const draft = {
    diff: {
      changedFiles: input.diff.files.length,
      additions: input.diff.additions,
      deletions: input.diff.deletions,
      files: input.diff.files,
    },
    findings: {
      inChangedFiles: items.length,
      onChangedLines: items.filter((item) => item.onChangedLine).length,
      omittedUnchangedFiles: omitted,
      bySeverity,
      items,
    },
    checks: {
      mode: "quick" as const,
      score: input.check.score,
      verification: input.check.verification,
      skipped: input.check.skipped,
    },
  };
  const risk = reviewRisk(draft);

  return {
    schemaVersion: 1,
    kind: "openpitstop-review",
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    repo: input.repo,
    baseRef: input.diff.baseRef,
    baseCommit: input.diff.baseCommit,
    headCommit: input.diff.headCommit,
    headBranch: input.diff.headBranch,
    ...draft,
    risk,
    recommendation: recommendationFor(risk),
    limits: [
      "Quick review mode: tests, build, flakiness checks and the verification stack are not run.",
      "Findings are attributed to changed files and changed lines by file/line overlap; this does not prove whether a finding is newly introduced without a baseline comparison.",
      "Findings outside changed files are counted as omitted and are not included in this packet; run `pitstop check deep .` for the full baseline.",
      "Zero-context diff hunks are used for line overlap; line numbers refer to the current working tree.",
    ],
  };
}

function statusLabel(file: ChangedFile): string {
  if (file.untracked) return "untracked";
  return file.status;
}

function countLabel(value: number | null): string {
  return value === null ? "binary" : String(value);
}

export function renderReviewMarkdown(report: ReviewReport, digest?: string): string {
  const lines: string[] = [];
  lines.push(`# OpenPitStop review: ${report.risk.level.toUpperCase()} risk`);
  lines.push("");
  lines.push(`**Base:** \`${report.baseRef}\` (\`${report.baseCommit.slice(0, 12)}\`)  `);
  lines.push(`**Working tree:** ${report.headBranch ? `\`${report.headBranch}\` at ` : ""}\`${report.headCommit.slice(0, 12)}\`  `);
  lines.push(`**Changed files:** ${report.diff.changedFiles} (+${report.diff.additions}/-${report.diff.deletions})  `);
  lines.push(`**Findings:** ${report.findings.inChangedFiles} in changed files, ${report.findings.onChangedLines} on changed lines`);
  lines.push("");
  lines.push(`**Recommendation:** ${report.recommendation}`);
  lines.push("");

  lines.push("## Changed files");
  if (report.diff.files.length === 0) {
    lines.push("");
    lines.push("No changed files.");
  } else {
    lines.push("");
    for (const file of report.diff.files.slice(0, 100)) {
      lines.push(`- \`${statusLabel(file)}\` \`${file.path}\` (+${countLabel(file.additions)}/-${countLabel(file.deletions)})`);
    }
    if (report.diff.files.length > 100) {
      lines.push(`- ...and ${report.diff.files.length - 100} more changed file(s); see the JSON packet.`);
    }
  }
  lines.push("");

  lines.push("## Findings on changed files");
  lines.push("");
  if (report.findings.items.length === 0) {
    lines.push("No findings were reported in changed files.");
  } else {
    for (const finding of report.findings.items.slice(0, 20)) {
      const location = finding.file
        ? `\`${finding.file}${finding.line ? `:${finding.line}` : ""}\``
        : "repository";
      lines.push(`### [${finding.severity.toUpperCase()}] ${finding.title}`);
      lines.push(`- **Location:** ${location} (${finding.onChangedLine ? "changed line" : "changed file, not on a modified line"})`);
      lines.push(`- **What:** ${finding.description}`);
      lines.push(`- **Why it matters:** ${finding.impact}`);
      lines.push(`- **Fix:** ${finding.suggestedFix}`);
      if (finding.addressable) lines.push(`- **Inspect:** \`pitstop inspect ${finding.id}\``);
      lines.push("");
    }
    if (report.findings.items.length > 20) {
      lines.push(`_...and ${report.findings.items.length - 20} more finding(s); see the JSON packet._`);
      lines.push("");
    }
  }

  lines.push("## Checks");
  lines.push("");
  lines.push(`- Quick score: **${report.checks.score.value}/100 (${report.checks.score.grade})**`);
  lines.push(`- Verification: **${report.checks.verification.verdict}**`);
  if (report.checks.skipped.length > 0) {
    lines.push("- Skipped checks (not evidence of absence):");
    for (const skipped of report.checks.skipped) {
      lines.push(`  - ${skipped.area}: ${skipped.reason}`);
    }
  }
  lines.push("");

  lines.push("## Limits");
  lines.push("");
  for (const limit of report.limits) lines.push(`- ${limit}`);
  if (digest) {
    lines.push("");
    lines.push(`_Sealed evidence digest (SHA-256): \`${digest}\`_`);
  }
  lines.push("");
  return lines.join("\n");
}
