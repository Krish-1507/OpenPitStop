/**
 * Shared secret/PII redaction for every agent-visible surface: sealed evidence,
 * reports, CLI output, pen snippets and MCP responses.
 *
 * Redaction is intentionally conservative about credential shapes and PII,
 * while keeping ordinary prose and code locations readable. Callers that must
 * preserve an explicit offline audit copy (for example the full holdout
 * evidence outside the repository) should opt out by calling `seal` directly.
 */

export const REDACTED = "[redacted]";

const PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)/gi;
const AUTHORIZATION_RE =
  /(^|[^A-Za-z0-9])(["']?authorization["']?\s*[:=]\s*)((?:"[^"\r\n]*"|'[^'\r\n]*'|`[^`\r\n]*`|[^\r\n,;]+))/gi;
const SENSITIVE_LABEL_RE =
  /(^|[^A-Za-z0-9])(["']?(?:api[_-]?key|access[_-]?key(?:[_-]?id)?|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|secret(?:[_-]?(?:access[_-]?)?key)?|token|password|passwd|passphrase|pwd|private[_-]?key|client[_-]?secret|session(?:[_-]?id)?|cookie|set[_-]?cookie|x[_-]?api[_-]?key|bearer)["']?\s*[:=]\s*)((?:"[^"\r\n]*"|'[^'\r\n]*'|`[^`\r\n]*`|[^\s,;'"\r\n}]+))/gi;
const URL_CREDENTIAL_RE = /\b([a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi;
const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const CARD_RE = /\b(?:\d[ -]?){12,18}\d\b/g;
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;

const SENSITIVE_KEY_RE =
  /^(?:(?:proxy[-_]?)?authorization|(?:set[-_]?)?cookie|x[-_]?api[-_]?key|api[-_]?key|(?:aws[-_]?)?access[-_]?key(?:[-_]?id)?|(?:aws[-_]?)?secret[-_]?access[-_]?key|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|bearer|token|password|passwd|passphrase|pwd|secret|client[-_]?secret|private[-_]?key|credentials?|session(?:[-_]?id)?|key[-_]?secret)$/i;

function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (double) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    double = !double;
  }
  return sum % 10 === 0;
}

function redactAssignedValue(_match: string, prefix: string, label: string, value: string): string {
  const quote = value[0];
  const quoted = quote === '"' || quote === "'" || quote === "`";
  return prefix + label + (quoted ? `${quote}${REDACTED}${quote}` : REDACTED);
}

/** Mask credential and PII shapes in free-form text. */
export function redactText(text: string): string {
  if (!text) return text;
  let out = text;
  out = out.replace(PRIVATE_KEY_RE, "[redacted-private-key]");
  out = out.replace(AUTHORIZATION_RE, redactAssignedValue);
  out = out.replace(SENSITIVE_LABEL_RE, redactAssignedValue);

  out = out.replace(/\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b/g, "[redacted-aws-key]");
  out = out.replace(/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, "[redacted-token]");
  out = out.replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "[redacted-token]");
  out = out.replace(/\bglpat-[A-Za-z0-9_-]{20,}\b/g, "[redacted-token]");
  out = out.replace(/\bnpm_[A-Za-z0-9]{20,}\b/g, "[redacted-token]");
  out = out.replace(/\bpypi-[A-Za-z0-9_-]{20,}\b/g, "[redacted-token]");
  out = out.replace(/\bhf_[A-Za-z0-9]{20,}\b/g, "[redacted-token]");
  out = out.replace(/\b[rs]k_(?:live|test)_[A-Za-z0-9]{10,}\b/g, "[redacted-key]");
  out = out.replace(/\bsk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g, "[redacted-key]");
  out = out.replace(/\bAIza[0-9A-Za-z_-]{30,}\b/g, "[redacted-google-key]");
  out = out.replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[redacted-slack-token]");
  out = out.replace(/\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g, "[redacted-sendgrid-key]");
  out = out.replace(/\b(?:dop|doo)_v1_[a-f0-9]{40,}\b/gi, "[redacted-digitalocean-token]");
  out = out.replace(/\bSK[0-9a-f]{32}\b/g, "[redacted-twilio-key]");
  out = out.replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[redacted-jwt]");

  out = out.replace(URL_CREDENTIAL_RE, "$1[redacted]@");
  out = out.replace(EMAIL_RE, "[redacted-email]");
  out = out.replace(CARD_RE, (candidate) => {
    const digits = candidate.replace(/\D/g, "");
    return digits.length >= 13 && digits.length <= 19 && luhnValid(digits)
      ? "[redacted-card]"
      : candidate;
  });
  out = out.replace(SSN_RE, "[redacted-ssn]");
  return out;
}

function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEY_RE.test(key.trim());
}

function redactDeepInner(value: unknown, stack: WeakSet<object>): unknown {
  if (typeof value === "string") return redactText(value);
  if (value === null || typeof value !== "object") return value;
  if (value instanceof Date) return new Date(value.getTime());
  if (stack.has(value)) return "[Circular]";
  stack.add(value);
  try {
    if (Array.isArray(value)) return value.map((entry) => redactDeepInner(entry, stack));
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (isSensitiveKey(key) && entry !== undefined && entry !== null) {
        out[key] = REDACTED;
      } else {
        out[key] = redactDeepInner(entry, stack);
      }
    }
    return out;
  } finally {
    stack.delete(value);
  }
}

/** Recursively redact strings and credential-named object fields without mutating the input. */
export function redactDeep<T>(value: T): T {
  return redactDeepInner(value, new WeakSet<object>()) as T;
}
