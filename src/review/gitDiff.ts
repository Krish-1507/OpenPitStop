import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

export type ChangedFileStatus = "added" | "modified" | "deleted" | "renamed" | "copied" | "unmerged" | "other";

export interface ChangedFile {
  path: string;
  previousPath?: string;
  status: ChangedFileStatus;
  additions: number | null;
  deletions: number | null;
  /** Inclusive [start, end] ranges of added/modified lines in the new file. */
  changedLines: Array<[number, number]>;
  untracked: boolean;
}

export interface WorkingTreeDiff {
  baseRef: string;
  baseCommit: string;
  headCommit: string;
  headBranch: string | null;
  files: ChangedFile[];
  additions: number;
  deletions: number;
}

function git(repo: string, args: string[]): { ok: boolean; stdout: string; stderr: string } {
  const result = spawnSync("git", ["-C", repo, ...args], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  return {
    ok: result.status === 0,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function mustGit(repo: string, args: string[]): string {
  const result = git(repo, args);
  if (!result.ok) {
    throw new Error(result.stderr.trim() || `git ${args.join(" ")} failed`);
  }
  return result.stdout;
}

function statusOf(letter: string): ChangedFileStatus {
  switch (letter.toUpperCase()) {
    case "A": return "added";
    case "M": return "modified";
    case "D": return "deleted";
    case "R": return "renamed";
    case "C": return "copied";
    case "U": return "unmerged";
    default: return "other";
  }
}

function parseNameStatus(output: string): Array<Pick<ChangedFile, "path" | "previousPath" | "status">> {
  const tokens = output.split("\0");
  const files: Array<Pick<ChangedFile, "path" | "previousPath" | "status">> = [];
  for (let index = 0; index < tokens.length; ) {
    const code = tokens[index++];
    if (!code) continue;
    const status = statusOf(code[0] ?? "");
    if (status === "renamed" || status === "copied") {
      const previousPath = tokens[index++];
      const nextPath = tokens[index++];
      if (nextPath) files.push({ path: nextPath, previousPath, status });
      continue;
    }
    const file = tokens[index++];
    if (file) files.push({ path: file, status });
  }
  return files;
}

function parseNumstat(output: string): Map<string, { additions: number | null; deletions: number | null }> {
  const tokens = output.split("\0");
  const stats = new Map<string, { additions: number | null; deletions: number | null }>();
  for (let index = 0; index < tokens.length; ) {
    const token = tokens[index++];
    if (!token) continue;
    const parts = token.split("\t");
    if (parts.length < 3) continue;
    const additions = parts[0] === "-" ? null : Number.parseInt(parts[0] ?? "0", 10);
    const deletions = parts[1] === "-" ? null : Number.parseInt(parts[1] ?? "0", 10);
    let file = parts.slice(2).join("\t");
    if (!file) {
      index++; // old path in rename/copy records
      file = tokens[index++] ?? "";
    }
    if (!file) continue;
    stats.set(file, {
      additions: Number.isFinite(additions) ? additions : null,
      deletions: Number.isFinite(deletions) ? deletions : null,
    });
  }
  return stats;
}

function parseChangedLines(diff: string): Map<string, Array<[number, number]>> {
  const result = new Map<string, Array<[number, number]>>();
  let current: string | null = null;
  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith("+++ ")) {
      const target = line.slice(4).trim();
      current = target === "/dev/null" ? null : target.replace(/^b\//, "");
      if (current && !result.has(current)) result.set(current, []);
      continue;
    }
    if (!current) continue;
    const match = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (!match) continue;
    const start = Number.parseInt(match[1] ?? "0", 10);
    const count = match[2] === undefined ? 1 : Number.parseInt(match[2], 10);
    if (count > 0) result.get(current)?.push([start, start + count - 1]);
  }
  return result;
}

function untrackedFiles(repo: string): ChangedFile[] {
  const output = mustGit(repo, ["ls-files", "--others", "--exclude-standard", "-z"]);
  const files: ChangedFile[] = [];
  for (const file of output.split("\0").filter(Boolean)) {
    let additions: number | null = 0;
    let changedLines: Array<[number, number]> = [];
    try {
      const stat = fs.statSync(path.join(repo, file));
      if (stat.size > 2 * 1024 * 1024) {
        additions = null;
      } else {
        const content = fs.readFileSync(path.join(repo, file), "utf8");
        if (content.includes("\0")) {
          additions = null;
        } else {
          const rawLines = content.length === 0 ? 0 : content.split(/\r?\n/).length;
          const lines = content.endsWith("\n") ? Math.max(0, rawLines - 1) : rawLines;
          additions = lines;
          if (lines > 0) changedLines = [[1, lines]];
        }
      }
    } catch {
      additions = null;
    }
    files.push({
      path: file.replace(/\\/g, "/"),
      status: "added",
      additions,
      deletions: 0,
      changedLines,
      untracked: true,
    });
  }
  return files;
}

/**
 * Snapshot the working tree against a base ref. This includes staged, unstaged
 * and untracked files, so `pitstop review` sees what a reviewer would see.
 */
export function readWorkingTreeDiff(repoInput: string, baseRef: string): WorkingTreeDiff {
  const repo = path.resolve(repoInput);
  if (!baseRef.trim() || baseRef.startsWith("-")) {
    throw new Error(`invalid base ref "${baseRef}"`);
  }
  if (!git(repo, ["rev-parse", "--is-inside-work-tree"]).ok) {
    throw new Error(`${repo} is not a git repository`);
  }

  const baseCommit = mustGit(repo, ["rev-parse", "--verify", `${baseRef}^{commit}`]).trim();
  const headCommit = mustGit(repo, ["rev-parse", "--verify", "HEAD"]).trim();
  const branch = mustGit(repo, ["rev-parse", "--abbrev-ref", "HEAD"]).trim();

  const nameStatus = parseNameStatus(mustGit(repo, ["-c", "core.quotepath=false", "diff", "--name-status", "-z", baseCommit, "--"]));
  const numstat = parseNumstat(mustGit(repo, ["-c", "core.quotepath=false", "diff", "--numstat", "-z", baseCommit, "--"]));
  const changedLines = parseChangedLines(mustGit(repo, [
    "-c", "core.quotepath=false",
    "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", baseCommit, "--",
  ]));

  const files = new Map<string, ChangedFile>();
  for (const entry of nameStatus) {
    const stat = numstat.get(entry.path);
    files.set(entry.path, {
      ...entry,
      additions: stat?.additions ?? null,
      deletions: stat?.deletions ?? null,
      changedLines: changedLines.get(entry.path) ?? [],
      untracked: false,
    });
  }
  for (const file of untrackedFiles(repo)) files.set(file.path, file);

  const list = [...files.values()].sort((a, b) => a.path.localeCompare(b.path));
  return {
    baseRef,
    baseCommit,
    headCommit,
    headBranch: branch === "HEAD" ? null : branch,
    files: list,
    additions: list.reduce((sum, file) => sum + (file.additions ?? 0), 0),
    deletions: list.reduce((sum, file) => sum + (file.deletions ?? 0), 0),
  };
}
