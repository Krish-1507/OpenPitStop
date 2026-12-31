import fs from "node:fs";
import path from "node:path";
import { commandExists, safeExec } from "./util.js";
import type { DuplicationResult } from "./types.js";

interface JscpdFile {
  path?: string;
}

interface JscpdDuplicate {
  files?: Array<JscpdFile | string>;
  lines?: number;
}

interface JscpdReport {
  duplicates?: JscpdDuplicate[];
}

export function analyzeDuplication(repo: string): DuplicationResult {
  const localBin = path.join(repo, "node_modules", ".bin", process.platform === "win32" ? "jscpd.cmd" : "jscpd");
  const jscpd = fs.existsSync(localBin) ? localBin : commandExists("jscpd") ? "jscpd" : null;
  if (!jscpd) {
    return {
      status: "skipped",
      note: "jscpd not found",
      cloneCount: 0,
      clones: [],
    };
  }

  const outDir = path.join(repo, ".pitstop", "jscpd");
  fs.mkdirSync(outDir, { recursive: true });
  safeExec(
    jscpd,
    ["--silent", "--reporters", "json", "--output", outDir, repo],
    repo,
    180000,
  );
  const reportPath = path.join(outDir, "jscpd-report.json");
  if (!fs.existsSync(reportPath)) {
    return {
      status: "error",
      note: "jscpd produced no report",
      cloneCount: 0,
      clones: [],
    };
  }
  try {
    const json = JSON.parse(fs.readFileSync(reportPath, "utf8")) as JscpdReport;
    const duplicates = Array.isArray(json.duplicates) ? json.duplicates : [];
    const clones = duplicates.slice(0, 5).map((duplicate) => ({
      files: (duplicate.files ?? []).map((file) =>
        typeof file === "string" ? file : (file.path ?? ""),
      ),
      lines: duplicate.lines ?? 0,
    }));
    return {
      status: "ok",
      cloneCount: duplicates.length,
      clones,
    };
  } catch {
    return {
      status: "error",
      note: "could not parse jscpd report",
      cloneCount: 0,
      clones: [],
    };
  }
}
