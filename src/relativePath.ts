import path from "node:path";

/** Repo-relative POSIX path for display, preserving non-absolute inputs. */
export function relativePath(repo: string, file: string): string;
export function relativePath(repo: string, file?: string): string | undefined;
export function relativePath(repo: string, file?: string): string | undefined {
  if (!file) return undefined;
  return (path.isAbsolute(file) ? path.relative(repo, file) : file).replace(/\\/g, "/");
}
