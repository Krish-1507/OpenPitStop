/**
 * audit/integrity.ts — report content digest.
 *
 * `contentDigest` is an independent layer over the report (including nested
 * finding/risk evidence), excluding only the root evidence block, the digest
 * itself and the candidate binding added by seal(). The v2 shared seal also
 * covers nested evidence; this digest is retained for audit-specific checks.
 * Legacy v1 reports remain readable but their top-level seal does not cover
 * nested evidence.
 */

import { createHash } from "node:crypto";
import { canonicalizeRoot } from "../evidence.js";

const ROOT_EXCLUDED = new Set(["evidence", "contentDigest", "candidateBinding"]);

export function contentDigestOf(value: object): string {
  return createHash("sha256").update(canonicalizeRoot(value, ROOT_EXCLUDED), "utf8").digest("hex");
}

export function contentDigestValid(value: object & { contentDigest?: unknown }): boolean {
  return typeof value.contentDigest === "string" && value.contentDigest === contentDigestOf(value);
}
