import fs from "node:fs";
import path from "node:path";
import type { ScanResult } from "./analyzers/types.js";

export function loadLatestScan(repo: string): ScanResult | null {
  const file = path.join(repo, ".pitstop", "scan-latest.json");
  if (!fs.existsSync(file)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")) as ScanResult;
  } catch {
    return null;
  }
}
