import fs from "node:fs";

/** Read a sandbox control file and look for a marker in one pass. */
export function controlHas(controlPath: string, needle: string): boolean {
  if (!fs.existsSync(controlPath)) return false;
  try {
    return fs.readFileSync(controlPath, "utf8").split(/\r?\n/).some((line) => line.includes(needle));
  } catch {
    return false;
  }
}

export function controlAborted(controlPath: string): boolean {
  return controlHas(controlPath, '"event":"abort"');
}
