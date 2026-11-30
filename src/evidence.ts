import { activeCandidate } from "./candidate.js";
import { createHash } from "node:crypto";

/**
 * evidence.ts — OpenPitStop's tamper-evident evidence chain.
 *
 * Every scan/cluster/verify document OpenPitStop writes carries a deterministic
 * cryptographic digest of its own content. If anyone edits the JSON after the
 * fact — a score inflated, a finding deleted — the digest stops matching and
 * OpenPitStop reports the chain as broken. No key material is involved: this is
 * not "who signed this" but "not a byte changed since OpenPitStop wrote it".
 *
 * That is tamper-EVIDENT, not tamper-PROOF: anyone holding the document can
 * recompute the digest after editing it. It proves accidental or unrecomputed
 * edits, and it does not authenticate the author. The v2 scheme protects
 * nested evidence blocks; v1 is still readable so 1.11 baselines can be checked.
 */

export const EVIDENCE_SCHEME = "pitstop-canonical-sha256-v2" as const;
export const LEGACY_EVIDENCE_SCHEME = "pitstop-canonical-sha256-v1" as const;

export interface OpenPitStopEvidence {
  scheme: typeof EVIDENCE_SCHEME | typeof LEGACY_EVIDENCE_SCHEME;
  /** sha256 hex over the canonical JSON of the document (root evidence excluded). */
  digest: string;
  /** Human description of what the digest covers. */
  of: string;
  signedAt: string;
}

/** Canonical JSON with only the root keys in `excluded` omitted. */
export function canonicalizeRoot(value: unknown, excluded: ReadonlySet<string>): string {
  return canonicalJson(value, 0, excluded);
}

function canonicalJson(value: unknown, depth: number, excluded: ReadonlySet<string>): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map((v) => canonicalJson(v, depth + 1, excluded)).join(",") + "]";
  const obj = value as Record<string, unknown>;
  const parts: string[] = [];
  for (const key of Object.keys(obj).sort()) {
    if (depth === 0 && excluded.has(key)) continue;
    if (obj[key] === undefined) continue; // JSON.stringify drops these on write
    parts.push(JSON.stringify(key) + ":" + canonicalJson(obj[key], depth + 1, excluded));
  }
  return "{" + parts.join(",") + "}";
}

const ROOT_EVIDENCE = new Set(["evidence"]);

/** Canonical JSON: keys sorted recursively, only root evidence omitted. */
export function canonicalize(value: unknown): string {
  return canonicalizeRoot(value, ROOT_EVIDENCE);
}

/** v1 excluded every key named evidence, at every depth. */
function legacyCanonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map((v) => legacyCanonicalize(v)).join(",") + "]";
  const obj = value as Record<string, unknown>;
  const parts: string[] = [];
  for (const key of Object.keys(obj).sort()) {
    if (key === "evidence") continue;
    if (obj[key] === undefined) continue;
    parts.push(JSON.stringify(key) + ":" + legacyCanonicalize(obj[key]));
  }
  return "{" + parts.join(",") + "}";
}

export function digestOf(value: unknown): string {
  return createHash("sha256").update(canonicalize(value), "utf8").digest("hex");
}

/** Attach a signed evidence block to a document (returns the document itself). */
export function seal<T extends object>(doc: T, of: string): T & { evidence: OpenPitStopEvidence } {
  const binding = activeCandidate();
  if (!("candidateBinding" in doc) && binding !== undefined) doc = { ...doc, candidateBinding: binding };
  const evidence: OpenPitStopEvidence = {
    scheme: EVIDENCE_SCHEME,
    digest: digestOf(doc),
    of,
    signedAt: new Date().toISOString(),
  };
  return { ...doc, evidence };
}

export type EvidenceStatus = "verified" | "tampered" | "missing";

export interface EvidenceCheck {
  status: EvidenceStatus;
  digest: string;
  expected?: string;
  reason?: string;
}

/**
 * Recompute the digest over a sealed document (excluding its own evidence
 * field) and compare against the claimed signature.
 */
export function checkEvidence(value: unknown): EvidenceCheck {
  const ev = (value as { evidence?: OpenPitStopEvidence })?.evidence;
  if (!ev || !ev.digest) {
    return {
      status: "missing",
      digest: digestOf(value),
      reason: "document carries no OpenPitStop evidence block — written by a non-OpenPitStop tool or pre-0.6.0",
    };
  }
  if (ev.scheme !== EVIDENCE_SCHEME && ev.scheme !== LEGACY_EVIDENCE_SCHEME) {
    return { status: "tampered", digest: digestOf(value), expected: ev.digest, reason: `unrecognized scheme "${ev.scheme}"` };
  }
  const digest =
    ev.scheme === LEGACY_EVIDENCE_SCHEME
      ? createHash("sha256").update(legacyCanonicalize(value), "utf8").digest("hex")
      : digestOf(value);
  if (digest !== ev.digest) {
    return {
      status: "tampered",
      digest,
      expected: ev.digest,
      reason: "digest does not match document content — evidence was edited after OpenPitStop wrote it",
    };
  }
  return {
    status: "verified",
    digest,
    ...(ev.scheme === LEGACY_EVIDENCE_SCHEME
      ? { reason: "legacy v1 seal verified; nested evidence keys are not covered, re-seal to upgrade" }
      : {}),
  };
}