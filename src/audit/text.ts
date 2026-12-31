import { redactText } from "../security/redact.js";

/**
 * audit/text.ts — small, security-aware text helpers.
 */

/** 1-based line excerpt, trimmed and capped. */
export function lineExcerpt(content: string, line: number, max = 160): string {
  const raw = content.split(/\r?\n/)[Math.max(0, line - 1)] ?? "";
  return redactText(raw.trim()).slice(0, max);
}

/** Mask credential-shaped text; evidence must never leak a secret. */
export function redact(text: string): string {
  return redactText(text);
}

export function normalizePath(file: string): string {
  return file.replace(/\\/g, "/").replace(/^\.\//, "");
}

export function relativePath(repo: string, file: string): string {
  const normalized = file.replace(/\\/g, "/");
  const root = repo.replace(/\\/g, "/").replace(/\/$/, "");
  return normalized.startsWith(root + "/") ? normalized.slice(root.length + 1) : normalized;
}

/** A stable short hash, used for finding ids. */
export function shortHash(input: string, length = 10): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  const value = (h2 >>> 0) * 0x100000000 + (h1 >>> 0);
  return value.toString(16).padStart(16, "0").slice(0, length);
}
