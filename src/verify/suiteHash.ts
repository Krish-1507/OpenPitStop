import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

const sha256 = (t: string) => createHash("sha256").update(t, "utf8").digest("hex");

/** Hash every file in the suite (manifest included, evidence/ excluded). */
export function hashSuiteFiles(dir: string): { files: Record<string, string>; hash: string } {
  const files: Record<string, string> = {};
  const stack = [dir];
  while (stack.length) {
    const d = stack.pop() as string;
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const abs = path.join(d, e.name);
      const rel = path.relative(dir, abs).replace(/\\/g, "/");
      if (e.isDirectory()) {
        if (e.name === "evidence") continue;
        stack.push(abs);
      } else if (e.isFile()) {
        files[rel] = sha256(fs.readFileSync(abs, "utf8"));
      }
    }
  }
  const hash = sha256(JSON.stringify(Object.fromEntries(Object.entries(files).sort())));
  return { files, hash };
}
