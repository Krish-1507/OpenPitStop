/**
 * Framework-aware sanitizer and request-source models. These are deliberately
 * small, explicit lists: a rule either models a known helper or it does not.
 * They are shared by the static rules and the dataflow passes so framework
 * knowledge has one place to grow instead of being duplicated per engine.
 */

export const ESCAPED_LT_RE =
  /\.replace\s*\(\s*\/<\s*\/g\s*,\s*["'](?:\\\\u003c|\\u003c|\\x3c|&lt;)["']\s*\)/i;

export const SAFE_HTML_SANITIZER_RE =
  /(?:DOMPurify\.sanitize|createDOMPurify|sanitizeHtml|sanitize-html|escapeHtml|xssFilter|validator\.escape|bleach\.clean|markupsafe\.escape|escape_html|html\.escape|he\.encode)\s*\(/i;

export const REQUEST_SOURCE_RE =
  /\b(?:req|request|ctx|context)\s*\.\s*(?:query|params|body|headers|cookies|files|nextUrl|searchParams|formData|json|GET|POST)\b|\bnextRequest\s*\.\s*(?:nextUrl|searchParams|json|formData|headers|cookies)\b|\bsearchParams\s*\.\s*get\s*\(/i;

export const FRAMEWORK_REQUEST_TYPE_RE =
  /\b(?:express\.)?(?:Request|IncomingMessage|HttpRequest|FastifyRequest|RequestEvent|APIGatewayProxyEvent|Context|KoaRequest|HapiRequest|NextRequest|ServerRequest)\b/;

export const NON_REQUEST_TYPE_RE = /\b(?:Response|ResponseInit|RequestInit|RequestOptions)\b/;

export const REQUEST_OBJECT_NAMES = [
  "req",
  "request",
  "ctx",
  "context",
  "nextRequest",
  "httpReq",
  "expressReq",
  "fastifyRequest",
] as const;

const SANITIZER_CALLEE_RE =
  /^(?:DOMPurify|createDOMPurify|validator|he|bleach|markupsafe|html)\.(?:sanitize|escape|clean|encode)$|^(?:sanitizeHtml|sanitize-html|escapeHtml|escapeHTML|htmlEscape|xssFilter|escape_html)$/;

export function isSanitizerCallee(name: string): boolean {
  return SANITIZER_CALLEE_RE.test(name) || SAFE_HTML_SANITIZER_RE.test(name + "(");
}

export function hasFrameworkRequestSource(text: string): boolean {
  return REQUEST_SOURCE_RE.test(text);
}
