import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

export function git(repo: string, args: string): string {
  return execFileSync("git", args.split(/\s+/).filter(Boolean), { cwd: repo, encoding: "utf8", stdio: "pipe" }).trim();
}

export function tempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function writeFile(repo: string, rel: string, content: string): void {
  const target = path.join(repo, rel);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content, "utf8");
}

export function putFile(file: string, content: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content, "utf8");
}

export function tmpRepo(files: Record<string, string>, prefix = "pitstop-test-"): string {
  const dir = tempDir(prefix);
  for (const [rel, content] of Object.entries(files)) writeFile(dir, rel, content);
  return dir;
}

export function commitFile(repo: string, file: string, content: string, msg: string): string {
  fs.writeFileSync(path.join(repo, file), content);
  execFileSync("git", ["add", "-A"], { cwd: repo });
  execFileSync("git", ["commit", "-q", "-m", msg, "--allow-empty"], { cwd: repo });
  return git(repo, "rev-parse HEAD");
}

export function commit(repo: string, files: Record<string, string>, msg: string): string {
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(repo, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content, "utf8");
  }
  execFileSync("git", ["add", "-A"], { cwd: repo });
  execFileSync("git", ["commit", "-q", "-m", msg, "--allow-empty"], { cwd: repo });
  return git(repo, "rev-parse HEAD");
}

export function initRepo(files: Record<string, string>): string {
  const dir = tmpRepo(files);
  execFileSync("git", ["init", "-q"], { cwd: dir });
  execFileSync("git", ["config", "user.email", "t@t.t"], { cwd: dir });
  execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });
  execFileSync("git", ["add", "-A"], { cwd: dir });
  execFileSync("git", ["commit", "-q", "-m", "baseline"], { cwd: dir });
  return dir;
}
