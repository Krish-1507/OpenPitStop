
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { checkEvidence, seal } from "../src/evidence.js";

function roundTrip(doc: object): object {
return JSON.parse(JSON.stringify(seal(doc, "pitstop scan result for /tmp/repo")));
}

function withKeys<T>(fn: (privatePem: string, publicPem: string) => T): T {
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
const saved: Record<string, string | undefined> = {
PITSTOP_EVIDENCE_KEY: process.env.PITSTOP_EVIDENCE_KEY,
PITSTOP_EVIDENCE_KEY_FILE: process.env.PITSTOP_EVIDENCE_KEY_FILE,
PITSTOP_EVIDENCE_PUBLIC_KEY: process.env.PITSTOP_EVIDENCE_PUBLIC_KEY,
PITSTOP_EVIDENCE_PUBLIC_KEY_FILE: process.env.PITSTOP_EVIDENCE_PUBLIC_KEY_FILE,
};
process.env.PITSTOP_EVIDENCE_KEY = privatePem;
process.env.PITSTOP_EVIDENCE_PUBLIC_KEY = publicPem;
delete process.env.PITSTOP_EVIDENCE_KEY_FILE;
delete process.env.PITSTOP_EVIDENCE_PUBLIC_KEY_FILE;
try {
return fn(privatePem, publicPem);
} finally {
for (const [name, value] of Object.entries(saved)) {
if (value === undefined) delete process.env[name];
else process.env[name] = value;
}
}
}

test("Ed25519 seal -> round-trip -> checkEvidence verifies the signature", () => {
withKeys(() => {
const persisted = roundTrip({ score: 100, grade: "A" }) as Record<string, any>;
assert.equal(persisted.evidence.signature.alg, "ed25519");
const check = checkEvidence(persisted);
assert.equal(check.status, "verified");
assert.equal(check.signatureStatus, "verified");
assert.ok(check.signatureKeyId);
});
});

test("without configured key material the signature is unverifiable, never assumed", () => {
const { privateKey } = generateKeyPairSync("ed25519");
const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const saved = process.env.PITSTOP_EVIDENCE_KEY;
process.env.PITSTOP_EVIDENCE_KEY = privatePem;
let persisted: Record<string, any>;
try {
persisted = roundTrip({ score: 1 }) as Record<string, any>;
} finally {
if (saved === undefined) delete process.env.PITSTOP_EVIDENCE_KEY;
else process.env.PITSTOP_EVIDENCE_KEY = saved;
}
const check = checkEvidence(persisted);
assert.equal(check.status, "verified");
assert.equal(check.signatureStatus, "unverifiable");
assert.match(check.reason ?? "", /no PITSTOP_EVIDENCE_PUBLIC_KEY/);
});

test("a signature made by one key does not verify under another pinned key", () => {
withKeys(() => {
const persisted = roundTrip({ score: 100 }) as Record<string, any>;
const other = generateKeyPairSync("ed25519");
process.env.PITSTOP_EVIDENCE_PUBLIC_KEY = other.publicKey.export({ type: "spki", format: "pem" }).toString();
const check = checkEvidence(persisted);
assert.equal(check.signatureStatus, "invalid");
assert.equal(check.status, "verified", "the digest is still intact; the AUTHOR is not");
assert.match(check.reason ?? "", /key id does not match/);
});
});

test("re-digesting an edited document without the private key leaves no signature", () => {
withKeys(() => {
const persisted = roundTrip({ score: 10 }) as Record<string, any>;
delete persisted.evidence.signature;
persisted.score = 100;
const savedKey = process.env.PITSTOP_EVIDENCE_KEY;
delete process.env.PITSTOP_EVIDENCE_KEY;
try {
const resealed = seal(persisted, "forged") as Record<string, any>;
assert.equal(resealed.evidence.signature, undefined, "an attacker without the key cannot produce a signature");
assert.equal(checkEvidence(JSON.parse(JSON.stringify(resealed))).signatureStatus, "absent");
} finally {
process.env.PITSTOP_EVIDENCE_KEY = savedKey as string;
}
});
});

test("a configured but invalid private key fails loudly instead of silently sealing unsigned", () => {
const saved = process.env.PITSTOP_EVIDENCE_KEY;
process.env.PITSTOP_EVIDENCE_KEY = "not-a-key";
try {
assert.throws(() => seal({ score: 1 }, "x"), /not a valid private key/);
} finally {
if (saved === undefined) delete process.env.PITSTOP_EVIDENCE_KEY;
else process.env.PITSTOP_EVIDENCE_KEY = saved;
}
});
