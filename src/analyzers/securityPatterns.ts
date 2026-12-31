/**
 * Shared primitives for the static security and taint passes. Keeping these
 * here stops the pattern rules, pen static pass and both dataflow engines from
 * drifting apart on the same shell-execution or call-argument semantics.
 */

export const CHILD_PROCESS_PREFIX =
  "(?:(?:child_process|cp|childProcess|nodeChildProcess)\\.|require\\s*\\(\\s*[\"'](?:node:)?child_process[\"']\\s*\\)\\.)?";

export const COMMAND_SINK_RE =
  /^(?:(?:child_process|cp|childProcess|nodeChildProcess)\.)?(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)$/;

export function moduleBasename(spec: string): string {
  const normalized = spec.replace(/^node:/, "").replace(/\\/g, "/");
  return normalized.split("/").pop() ?? "";
}

export function isChildProcessModule(spec: string): boolean {
  return moduleBasename(spec) === "child_process";
}

/** Return the source text between the first call's parentheses. */
export function callArgument(match: string): string | null {
  const open = match.indexOf("(");
  if (open === -1) return null;
  let depth = 0;
  for (let i = open; i < match.length; i++) {
    if (match[i] === "(") depth++;
    else if (match[i] === ")") {
      depth--;
      if (depth === 0) return match.slice(open + 1, i);
    }
  }
  return match.slice(open + 1);
}

export function hasInterpolationOrConcat(value: string): boolean {
  return /\$\{[\s\S]{0,40}?\}|["'`]\s*\+/.test(value);
}

/** Static command rule: interpolated or concatenated shell argument. */
export function commandInjectionRe(names: string): RegExp {
  return new RegExp(
    "(?<![.\\w$])" +
      CHILD_PROCESS_PREFIX +
      "(?:" +
      names +
      ")\\s*\\(\\s*[`\"']?[^\\n]{0,160}?(?:\\$\\{[^\\n]{0,40}?\\}|[\"'`]\\s*\\+)",
    "g",
  );
}

/** Pen probe rule for a template literal containing interpolation. */
export function commandTemplateRe(names: string): RegExp {
  return new RegExp(
    "(?<![.\\w$])" + CHILD_PROCESS_PREFIX + "(?:" + names + ")\\s*\\(\\s*(?:[`\"'])[^`\"\\n]*\\$\\{",
    "i",
  );
}

/** Pen probe rule for a quoted string followed by concatenation. */
export function commandConcatRe(names: string): RegExp {
  return new RegExp(
    "(?<![.\\w$])" +
      CHILD_PROCESS_PREFIX +
      "(?:" +
      names +
      ")\\s*\\(\\s*(?:'|\")[^'\"\\n]*[\"']\\s*\\+\\s*(?!['\"])[\\w.[\\]]+",
    "i",
  );
}
