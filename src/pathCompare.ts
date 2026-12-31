import fs from "node:fs";
import path from "node:path";

export function samePath(left: string, right: string): boolean {
  try {
    const a = fs.realpathSync.native(left);
    const b = fs.realpathSync.native(right);
    return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch {
    const a = path.resolve(left);
    const b = path.resolve(right);
    return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  }
}
