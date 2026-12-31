import fs from "node:fs";
import path from "node:path";
import { sealRedacted } from "../evidence.js";

/** Seal a verification result document into .pitstop/ with a timestamped name. */
export function sealResultDocument<T extends { repo: string }>(
  result: T,
  prefix: string,
  label: string,
  fields: Record<string, unknown>,
): { sealedPath: string; evidence: unknown } {
  const outDir = path.join(result.repo, ".pitstop");
  fs.mkdirSync(outDir, { recursive: true });
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const sealedPath = path.join(outDir, `${prefix}-${ts}.json`);
  const sealed = sealRedacted({ timestamp: new Date().toISOString(), repo: result.repo, ...fields }, label);
  fs.writeFileSync(sealedPath, JSON.stringify(sealed, null, 2));
  return { sealedPath, evidence: (sealed as { evidence?: unknown }).evidence };
}
