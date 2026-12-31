import fs from "node:fs";
import path from "node:path";
import { sealRedacted } from "../evidence.js";
import { redactDeep, redactText } from "../security/redact.js";
import { renderReviewMarkdown, type ReviewReport } from "./report.js";

/** Write the Markdown packet and sealed JSON packet under `.pitstop/`. */
export function writeReviewPacket(repo: string, report: ReviewReport): ReviewReport {
  const outDir = path.join(repo, ".pitstop");
  fs.mkdirSync(outDir, { recursive: true });
  const ts = report.generatedAt.replace(/[:.]/g, "-");
  const jsonFile = path.join(outDir, `review-${ts}.json`);
  const markdownFile = path.join(outDir, `review-${ts}.md`);
  const jsonPath = path.relative(repo, jsonFile).replace(/\\/g, "/");
  const markdownPath = path.relative(repo, markdownFile).replace(/\\/g, "/");

  const draft: ReviewReport = redactDeep({
    ...report,
    artifacts: { jsonPath, markdownPath },
    evidencePath: jsonPath,
  });
  const sealed = sealRedacted(draft, `pitstop review of ${repo} against ${report.baseRef}`);
  const json = JSON.stringify(sealed, null, 2);
  fs.writeFileSync(jsonFile, json);
  fs.writeFileSync(path.join(outDir, "review-latest.json"), json);

  const markdown = redactText(renderReviewMarkdown(draft, sealed.evidence.digest));
  fs.writeFileSync(markdownFile, markdown);
  fs.writeFileSync(path.join(outDir, "review-latest.md"), markdown);
  return draft;
}
