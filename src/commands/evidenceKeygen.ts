import { Command } from "commander";
import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import chalk from "chalk";

/**
* `pitstop evidence-keygen` — create the Ed25519 keypair that turns sealed
* evidence into signed evidence. The private key stays local (or in a CI
* secret) and is never written to an evidence document; only its key id and
* signature travel. The public key is the trust root a verifier pins.
*/
export const evidenceKeygen = new Command("evidence-keygen")
.description("generate an Ed25519 keypair for signing sealed OpenPitStop evidence")
.argument("[dir]", "directory to write keys into (default: .pitstop/keys)", ".pitstop/keys")
.option("--force", "overwrite existing key files")
.action((dirArg: string, options: { force?: boolean }) => {
const dir = path.resolve(dirArg);
const privatePath = path.join(dir, "evidence-private.pem");
const publicPath = path.join(dir, "evidence-public.pem");
fs.mkdirSync(dir, { recursive: true });
for (const p of [privatePath, publicPath]) {
if (fs.existsSync(p) && !options.force) {
throw new Error(`refusing to overwrite ${p} — pass --force to replace an existing key`);
}
}
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
fs.writeFileSync(privatePath, privateKey.export({ type: "pkcs8", format: "pem" }).toString(), { mode: 0o600 });
fs.writeFileSync(publicPath, publicKey.export({ type: "spki", format: "pem" }).toString(), { mode: 0o644 });
try {
fs.chmodSync(privatePath, 0o600);
} catch {
/* best effort on filesystems without POSIX modes */
}

console.log(chalk.green("Ed25519 evidence keypair generated."));
console.log(chalk.dim(" private: ") + privatePath + chalk.dim(" (keep secret; .pitstop is gitignored)"));
console.log(chalk.dim(" public:  ") + publicPath + chalk.dim(" (pin this in the verifier)"));
console.log("");
console.log(chalk.bold("Sign scans in this workspace:"));
console.log(chalk.cyan(` PITSTOP_EVIDENCE_KEY_FILE="${path.relative(process.cwd(), privatePath)}" pitstop scan .`));
console.log(chalk.bold("Require that signature in CI:"));
console.log(chalk.cyan(` PITSTOP_EVIDENCE_PUBLIC_KEY_FILE="${path.relative(process.cwd(), publicPath)}" pitstop gate . --require-signature`));
console.log(
chalk.dim(
"\nIn CI, store the private PEM as a secret (base64, PEM or JWK) and pass it through PITSTOP_EVIDENCE_KEY; store only the public key where you verify.",
),
);
});
