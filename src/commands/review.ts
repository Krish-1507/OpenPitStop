import { Command } from "commander";
import chalk from "chalk";
import fs from "node:fs";
import path from "node:path";
import { runCheck } from "../checks/run.js";
import { redactDeep, redactText } from "../security/redact.js";
import { createSpinner } from "../ui/spinner.js";
import { readWorkingTreeDiff } from "../review/gitDiff.js";
import { writeReviewPacket } from "../review/persist.js";
import { buildReviewReport, type ReviewReport } from "../review/report.js";

function riskColor(level: ReviewReport["risk"]["level"]): (text: string) => string {
  if (level === "high") return chalk.red;
  if (level === "medium") return chalk.yellow;
  if (level === "unknown") return chalk.magenta;
  if (level === "none") return chalk.dim;
  return chalk.green;
}

function renderTerminalReview(report: ReviewReport): string {
  const paint = riskColor(report.risk.level);
  const lines: string[] = [];
  lines.push(`${chalk.bold("Risk:")} ${paint(report.risk.level.toUpperCase())} - ${report.risk.reasons[0] ?? ""}`);
  lines.push(`${chalk.bold("Base:")} ${report.baseRef} (${report.baseCommit.slice(0, 12)}) -> working tree`);
  lines.push(
    `${chalk.bold("Diff:")} ${report.diff.changedFiles} file(s), +${report.diff.additions}/-${report.diff.deletions}`,
  );
  lines.push(
    `${chalk.bold("Findings:")} ${report.findings.inChangedFiles} in changed files, ${report.findings.onChangedLines} on changed lines`,
  );
  if (report.findings.items.length > 0) {
    lines.push("");
    lines.push(chalk.bold("Top changed-file findings:"));
    for (const finding of report.findings.items.slice(0, 5)) {
      const where = `${finding.file ?? "repository"}${finding.line ? `:${finding.line}` : ""}`;
      lines.push(
        `  ${finding.severity.toUpperCase()} ${finding.onChangedLine ? "(changed line)" : "(changed file)"} ${finding.title} - ${where}`,
      );
    }
  }
  lines.push("");
  lines.push(`${chalk.bold("Recommendation:")} ${report.recommendation}`);
  if (report.artifacts) {
    lines.push("");
    lines.push(chalk.dim(`Markdown packet: ${report.artifacts.markdownPath}`));
    lines.push(chalk.dim(`Sealed JSON:     ${report.artifacts.jsonPath}`));
  }
  return redactText(lines.join("\n"));
}

export const review = new Command("review")
  .description(
    "Review the current working tree or a branch diff: changed files, changed-line findings, " +
      "quick-check evidence, and a sealed PR-ready packet (Markdown + JSON).",
  )
  .argument("[ref-or-repo]", "base git ref (defaults to HEAD) or repository path", ".")
  .option("--base <ref>", "base git ref to compare against (default: HEAD)")
  .option("--json", "print the machine-readable review packet")
  .action(async (target: string, opts: { base?: string; json?: boolean }) => {
    const targetPath = path.resolve(target);
    const targetIsDir = fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const repo = opts.base || targetIsDir ? targetPath : process.cwd();
    const base = opts.base ?? (targetIsDir ? "HEAD" : target);

    const spin = opts.json ? null : createSpinner("Reviewing the diff and running quick checks");
    try {
      const diff = readWorkingTreeDiff(repo, base);
      const check = await runCheck(repo, "quick", { includeAllFindings: true });
      const report = writeReviewPacket(repo, buildReviewReport({ repo, diff, check }));
      spin?.succeed(`Review complete: ${report.risk.level.toUpperCase()} risk`);

      if (opts.json) {
        console.log(JSON.stringify(redactDeep(report), null, 2));
      } else {
        console.log(renderTerminalReview(report));
      }
    } catch (error) {
      spin?.fail("Review failed");
      if (opts.json) {
        console.log(JSON.stringify(redactDeep({ ok: false, error: (error as Error).message }), null, 2));
      } else {
        console.error(chalk.red(redactText(`\nReview failed: ${(error as Error).message}\n`)));
      }
      process.exitCode = 1;
    }
  });

export default review;
