import { activeCandidate } from "./candidateContext.js";
import { redactDeep } from "./security/redact.js";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import fs from "node:fs";

/**
 * evidence.ts — OpenPitStop's tamper-evident evidence chain.
 *
 * Every scan/cluster/verify document OpenPitStop writes carries a deterministic
 * cryptographic digest of its own content. If anyone edits the JSON after the
 * fact — a score inflated, a finding deleted — the digest stops matching and
 * OpenPitStop reports the chain as broken. On its own this is tamper-EVIDENT,
 * not tamper-PROOF: anyone holding the document can recompute the digest.
 *
 * Set PITSTOP_EVIDENCE_KEY (PEM/JWK/base64, or a *_FILE path) and seal()
 * additionally attaches an Ed25519 signature over the digest metadata. A
 * verifier that trusts only the matching public key can then distinguish a
 * document OpenPitStop wrote from one an editor re-digested. This authenticates
 * authorship under a pinned key; it does not make the key trust root automatic.
 *
 * v2 protects nested evidence blocks; v1 is still readable so 1.11 baselines
 * can be checked. Signatures are additive: unsigned v2 documents remain valid
 * for backward compatibility, and `gate --require-signature` can demand them.
 */

export const EVIDENCE_SCHEME = "pitstop-canonical-sha256-v2" as const;
export const LEGACY_EVIDENCE_SCHEME = "pitstop-canonical-sha256-v1" as const;
export const EVIDENCE_SIGNATURE_ALG = "ed25519" as const;

export interface EvidenceSignature {
  alg: typeof EVIDENCE_SIGNATURE_ALG;
  /** SHA-256 of the DER-encoded public key, first 16 hex chars. */
  keyId: string;
  /** Base64 Ed25519 signature over the canonical digest metadata. */
  value: string;
}

export interface OpenPitStopEvidence {
  scheme: typeof EVIDENCE_SCHEME | typeof LEGACY_EVIDENCE_SCHEME;
  /** sha256 hex over the canonical JSON of the document (root evidence excluded). */
  digest: string;
  /** Human description of what the digest covers. */
  of: string;
  signedAt: string;
  /** Present when a signing key was configured at write time. */
  signature?: EvidenceSignature;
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

/**
 * Read key material from an environment variable, or from the file path in the
 * matching _FILE variable. PEM, base64-encoded PEM and JWK JSON are accepted so
 * CI secret stores can carry the key in whichever shape they support.
 */
function readKeyMaterial(valueEnv: string, fileEnv: string): { source: string; material: string } | null {
  const inline = process.env[valueEnv];
  if (inline && inline.trim()) return { source: valueEnv, material: inline.trim() };
  const file = process.env[fileEnv];
  if (file && file.trim()) {
    try {
      return { source: fileEnv, material: fs.readFileSync(file.trim(), "utf8").trim() };
    } catch (error) {
      throw new Error(`${fileEnv} points at an unreadable key file: ${(error as Error).message}`);
    }
  }
  return null;
}

function importKey(material: string, kind: "private" | "public"): KeyObject {
  const trimmed = material.trim();
  let input: string | Record<string, unknown> = trimmed;
  if (trimmed.startsWith("{")) {
    try {
      input = JSON.parse(trimmed) as Record<string, unknown>;
    } catch (error) {
      throw new Error(`key is JSON but cannot be parsed: ${(error as Error).message}`);
    }
  } else if (!trimmed.includes("BEGIN") && /^[A-Za-z0-9+/=\s]+$/.test(trimmed)) {
    input = Buffer.from(trimmed.replace(/\s+/g, ""), "base64").toString("utf8");
  } else {
    input = trimmed.replace(/\\n/g, "\n");
  }
  try {
    return kind === "private"
      ? createPrivateKey(input as never)
      : createPublicKey(input as never);
  } catch (error) {
    throw new Error(`not a valid ${kind} key: ${(error as Error).message}`);
  }
}

function publicKeyFor(privateKey: KeyObject): KeyObject {
  return createPublicKey(privateKey);
}

function keyIdOf(publicKey: KeyObject): string {
  const der = publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex").slice(0, 16);
}

/** The exact metadata an Ed25519 signature covers. */
function signaturePayload(digest: string, of: string, signedAt: string): string {
  return JSON.stringify({
    alg: EVIDENCE_SIGNATURE_ALG,
    digest,
    of,
    signedAt,
    scheme: EVIDENCE_SCHEME,
  });
}

/**
 * Sign with the configured private key, if any. A configured-but-unusable key
 * throws rather than silently writing an unsigned document.
 */
function signEvidence(digest: string, of: string, signedAt: string): EvidenceSignature | undefined {
  const found = readKeyMaterial("PITSTOP_EVIDENCE_KEY", "PITSTOP_EVIDENCE_KEY_FILE");
  if (!found) return undefined;
  const privateKey = importKey(found.material, "private");
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`${found.source} must be an Ed25519 private key (got ${privateKey.asymmetricKeyType ?? "unknown"})`);
  }
  const publicKey = publicKeyFor(privateKey);
  const value = cryptoSign(null, Buffer.from(signaturePayload(digest, of, signedAt), "utf8"), privateKey).toString("base64");
  return { alg: EVIDENCE_SIGNATURE_ALG, keyId: keyIdOf(publicKey), value };
}

function configuredPublicKey(): KeyObject | null {
  const found = readKeyMaterial("PITSTOP_EVIDENCE_PUBLIC_KEY", "PITSTOP_EVIDENCE_PUBLIC_KEY_FILE");
  if (found) return importKey(found.material, "public");
  // Convenience for local verification: a verifier that already holds the
  // private key can derive its public key. CI should pin only the public half.
  const privateFound = readKeyMaterial("PITSTOP_EVIDENCE_KEY", "PITSTOP_EVIDENCE_KEY_FILE");
  if (privateFound) return publicKeyFor(importKey(privateFound.material, "private"));
  return null;
}

/** Attach a sealed evidence block to a document (returns the document itself). */
export function seal<T extends object>(doc: T, of: string): T & { evidence: OpenPitStopEvidence } {
  const binding = activeCandidate();
  if (!("candidateBinding" in doc) && binding !== undefined) doc = { ...doc, candidateBinding: binding };
  const signedAt = new Date().toISOString();
  const digest = digestOf(doc);
  const signature = signEvidence(digest, of, signedAt);
  const evidence: OpenPitStopEvidence = {
    scheme: EVIDENCE_SCHEME,
    digest,
    of,
    signedAt,
    ...(signature ? { signature } : {}),
  };
  return { ...doc, evidence };
}

/** Redact agent-visible evidence, then attach a seal over the redacted copy. */
export function sealRedacted<T extends object>(doc: T, of: string): T & { evidence: OpenPitStopEvidence } {
  return seal(redactDeep(doc), of);
}

export type EvidenceStatus = "verified" | "tampered" | "missing";
export type EvidenceSignatureStatus = "verified" | "invalid" | "unverifiable" | "absent";

export interface EvidenceCheck {
  status: EvidenceStatus;
  digest: string;
  expected?: string;
  reason?: string;
  signatureStatus?: EvidenceSignatureStatus;
  signatureKeyId?: string;
}

/**
 * Recompute the digest over a sealed document (excluding its own evidence
 * field) and, when a signature is present, verify it against the configured
 * public key. Missing key material leaves the digest result intact but marks
 * the signature `unverifiable` — never `verified` by assumption.
 */
/** Read a sealed JSON document and verify its evidence block. */
export function checkEvidenceFile(file: string): EvidenceCheck {
  try {
    const raw = fs.readFileSync(file, "utf8");
    const clean = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
    return checkEvidence(JSON.parse(clean));
  } catch (e: any) {
    return { status: "tampered", digest: "", reason: e.message };
  }
}

export function checkEvidence(value: unknown): EvidenceCheck {
  const ev = (value as { evidence?: OpenPitStopEvidence })?.evidence;
  if (!ev || typeof ev !== "object" || !ev.digest) {
    return {
      status: "missing",
      digest: digestOf(value),
      signatureStatus: "absent",
      reason: "document carries no OpenPitStop evidence block — written by a non-OpenPitStop tool or pre-0.6.0",
    };
  }
  if (ev.scheme !== EVIDENCE_SCHEME && ev.scheme !== LEGACY_EVIDENCE_SCHEME) {
    return {
      status: "tampered",
      digest: digestOf(value),
      expected: ev.digest,
      signatureStatus: ev.signature ? "invalid" : "absent",
      reason: `unrecognized scheme "${ev.scheme}"`,
    };
  }
  const digest =
    ev.scheme === LEGACY_EVIDENCE_SCHEME
      ? createHash("sha256").update(legacyCanonicalize(value), "utf8").digest("hex")
      : digestOf(value);

  const sig = ev.signature;
  if (!sig) {
    if (digest !== ev.digest) {
      return {
        status: "tampered",
        digest,
        expected: ev.digest,
        signatureStatus: "absent",
        reason: "digest does not match document content — evidence was edited after OpenPitStop wrote it",
      };
    }
    return {
      status: "verified",
      digest,
      signatureStatus: "absent",
      ...(ev.scheme === LEGACY_EVIDENCE_SCHEME
        ? { reason: "legacy v1 seal verified; nested evidence keys are not covered, re-seal to upgrade" }
        : {}),
    };
  }

  if (sig.alg !== EVIDENCE_SIGNATURE_ALG || typeof sig.value !== "string" || !sig.value) {
    return {
      status: "tampered",
      digest,
      expected: ev.digest,
      signatureStatus: "invalid",
      reason: "evidence signature is malformed",
    };
  }
  if (digest !== ev.digest) {
    return {
      status: "tampered",
      digest,
      expected: ev.digest,
      signatureStatus: "invalid",
      reason: "digest does not match document content — evidence was edited after OpenPitStop wrote it",
    };
  }
  let publicKey: KeyObject | null;
  try {
    publicKey = configuredPublicKey();
  } catch (error) {
    return {
      status: "verified",
      digest,
      signatureStatus: "unverifiable",
      signatureKeyId: sig.keyId,
      reason: `signature present but the configured public key is unusable: ${(error as Error).message}`,
    };
  }
  if (!publicKey) {
    return {
      status: "verified",
      digest,
      signatureStatus: "unverifiable",
      signatureKeyId: sig.keyId,
      reason: "signature present but no PITSTOP_EVIDENCE_PUBLIC_KEY is configured — run `gate --require-signature` only with a pinned key",
    };
  }
  if (publicKey.asymmetricKeyType !== "ed25519") {
    return {
      status: "verified",
      digest,
      signatureStatus: "unverifiable",
      signatureKeyId: sig.keyId,
      reason: `configured public key is ${publicKey.asymmetricKeyType ?? "unknown"}, not Ed25519`,
    };
  }
  if (keyIdOf(publicKey) !== sig.keyId) {
    return {
      status: "verified",
      digest,
      signatureStatus: "invalid",
      signatureKeyId: sig.keyId,
      reason: "signature key id does not match the pinned public key",
    };
  }
  const ok = cryptoVerify(
    null,
    Buffer.from(signaturePayload(String(ev.digest), ev.of, ev.signedAt), "utf8"),
    publicKey,
    Buffer.from(sig.value, "base64"),
  );
  if (!ok) {
    return {
      status: "tampered",
      digest,
      expected: ev.digest,
      signatureStatus: "invalid",
      signatureKeyId: sig.keyId,
      reason: "Ed25519 signature does not verify — the document was not signed by the pinned key",
    };
  }
  return {
    status: "verified",
    digest,
    signatureStatus: "verified",
    signatureKeyId: sig.keyId,
    ...(ev.scheme === LEGACY_EVIDENCE_SCHEME
      ? { reason: "legacy v1 seal verified; nested evidence keys are not covered, re-seal to upgrade" }
      : {}),
  };
}
