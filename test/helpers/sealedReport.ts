import fs from "node:fs";
import path from "node:path";
import { seal } from "../../src/evidence.js";

export function writeSealedGateReport(
  repo: string,
  filename: string,
  label: string,
  verdict: string,
  extra: Record<string, unknown> = {},
): string {
  const dir = path.join(repo, ".pitstop");
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, filename);
  fs.writeFileSync(
    file,
    JSON.stringify(seal({ timestamp: new Date().toISOString(), repo, verdict, reasons: [], ...extra }, `${label} ${repo}`), null, 2),
  );
  return file;
}
