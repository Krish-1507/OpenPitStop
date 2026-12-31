/**
 * Shared sink definitions for the security dataflow engines. Kept in one
 * place so the Babel pass and the TypeScript-checker pass cannot drift apart.
 */

export type SinkSeverity = "high" | "critical" | "medium";

export interface SinkRule {
  re: RegExp;
  category: string;
  severity: SinkSeverity;
  /** Position of the user-controlled argument. */
  arg: number;
  what: string;
  fix: string;
}

export const SECURITY_SINKS: readonly SinkRule[] = [
  {
    re: /^(?:[A-Za-z_$][\w$]*\.)?(?:res|reply|response|ctx)\.redirect$/,
    category: "open-redirect",
    severity: "medium",
    arg: 0,
    what: "redirect destination",
    fix: "allowlist redirect destinations (constant allowlist or same-origin check) before res.redirect",
  },
  {
    re: /^(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?|got(?:\.(?:get|post))?|needle(?:\.(?:get|post))?|superagent(?:\.(?:get|post))?|request|https?\.(?:get|request))$/,
    category: "ssrf",
    severity: "high",
    arg: 0,
    what: "outbound request URL",
    fix: "allow only an explicit host allowlist and block private/link-local ranges before the request",
  },
  {
    re: /^(?:(?:child_process|cp|childProcess|nodeChildProcess)\.)?(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)$/,
    category: "command-injection",
    severity: "critical",
    arg: 0,
    what: "shell command",
    fix: "never build a shell command from request data; use execFile with a fixed binary and an argument array",
  },
  {
    re: /^(?:fs\.)?(?:readFile|readFileSync|readdir|readdirSync|createReadStream|writeFile|writeFileSync|stat|statSync)$/,
    category: "path-traversal",
    severity: "high",
    arg: 0,
    what: "filesystem path",
    fix: "resolve the path and reject anything that escapes a fixed root before reading or writing",
  },
  {
    re: /^(?:(?:res|reply|response|ctx)\.)?sendFile$/,
    category: "path-traversal",
    severity: "high",
    arg: 0,
    what: "response file path",
    fix: "resolve the requested file under a fixed root, reject traversal, and serve it with res.sendFile only after validation",
  },
  {
    re: /^(?:[A-Za-z_$][\w$]*\.)?(?:\$?queryRawUnsafe|\$?executeRawUnsafe|query|execute|raw|unsafe|whereRaw|orderByRaw|groupByRaw|havingRaw|joinRaw|fromRaw|literal|sql)$/,
    category: "sql-injection",
    severity: "high",
    arg: 0,
    what: "raw SQL query text",
    fix: "use parameterized queries/ORM methods; never pass request-derived text into raw or unsafe SQL",
  },
];

/** Resolve a callee path such as `res.redirect` to its sink rule. */
export function sinkRuleFor(calleePath: string): SinkRule | null {
  for (const rule of SECURITY_SINKS) if (rule.re.test(calleePath)) return rule;
  return null;
}
