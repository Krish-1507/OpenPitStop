import { lineOf } from "./util.js";

/**
 * routes.ts — language-aware HTTP route discovery shared by `pitstop pen`
 * (dynamic route inventory) and ledger mode (endpoint discovery).
 *
 * Heuristic by design: a route match is a lead, never a proof. Frameworks
 * covered: Express/Fastify/plain http (JS), Flask/FastAPI/Django (Python),
 * gin/echo/chi/gorilla-mux/net-http (Go), axum/actix-web (Rust), Spring
 * (Java), ASP.NET (C#), shelf (Dart).
 */

export interface RouteMatch {
  method: string;
  path: string;
  line: number;
}

export const ROUTE_EXTS = [
  ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
  ".py",
  ".go",
  ".rs",
  ".java", ".kt",
  ".cs",
  ".dart",
];

/** Express / Fastify / plain Node. */
const JS_ROUTE_RE =
  /(?:^|\s)(?:app|router|route|fastify|server|instance|application)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*(['"`])([^'"`]+)\2/g;

/** Flask / FastAPI decorators + Django urlpatterns. */
const PY_ROUTE_RE =
  /@\s*[\w.]*\.\s*(route|get|post|put|patch|delete)\s*\(\s*(['"])([^'"]+)\2|\b(?:path|re_path)\s*\(\s*(['"])([^'"]+)\4\s*,\s*\s*views\.([\w]+)/g;

/**
 * Go: gin (r.GET), echo (e.GET), fiber (app.Get), chi/gorilla (r.Get,
 * r.HandleFunc), net/http (http.HandleFunc/Handle). Chi/gorilla/net-http
 * registrations are method-agnostic — probe as GET (least destructive).
 */
const GO_ROUTE_RE =
  /\.\s*(?:(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Any)\s*\(\s*(['"`])([^'"`]+)\2|(HandleFunc|Handle)\s*\(\s*(['"`])([^'"`]+)\5)/g;

/** Rust: axum `.route("/x", get(handler))` and actix-web `#[get("/x")]` macros. */
const RS_ROUTE_RE =
  /\.\s*route\s*\(\s*(['"])([^'"]+)\1\s*,\s*(get|post|put|patch|delete)\s*\(|#\s*\[\s*(get|post|put|patch|delete)\s*\(\s*(['"])([^'"]+)\5\s*\)\s*\]/g;

/** Java Spring: @GetMapping / @PostMapping / @RequestMapping. */
const JAVA_ROUTE_RE =
  /@\s*(GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping)\s*\(\s*(?:path\s*=\s*)?(["'])([^"']+)\2/g;

/** ASP.NET: [HttpGet("...")] / [HttpPost("...")] / [Route("...")]. */
const CS_ROUTE_RE =
  /#?\s*\[\s*(HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete|Route)\s*\(\s*(["'])([^"']+)\2/g;

/** Dart shelf: router.get('/path', ...) etc. */
const DART_ROUTE_RE =
  /\b(?:router|app|server|route)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*(['"])([^'"]+)\2/g;

const METHOD_OF = (m: string): string => {
  const u = m.toUpperCase();
  if (u === "ANY" || u === "HANDLEFUNC" || u === "HANDLE" || u === "ROUTE") return "GET";
  return u;
};

interface ExtractedRoute {
  method: string;
  path: string;
}

type RouteExtractor = (m: RegExpExecArray) => ExtractedRoute | null;

interface RouteScanConfig {
  re: RegExp;
  extract: RouteExtractor;
}

function simpleRoute(m: RegExpExecArray): ExtractedRoute {
  return { method: m[1].toUpperCase(), path: m[3] };
}

function pythonRoute(m: RegExpExecArray): ExtractedRoute | null {
  if (m[3]) return { method: m[1] === "route" ? "POST" : m[1].toUpperCase(), path: m[3] };
  if (m[5]) return { method: "POST", path: m[5] };
  return null;
}

function goRoute(m: RegExpExecArray): ExtractedRoute | null {
  const p = m[3] || m[6] || "";
  if (!p) return null;
  return { method: METHOD_OF(m[1] || m[4] || ""), path: p };
}

function rustRoute(m: RegExpExecArray): ExtractedRoute | null {
  const p = m[2] || m[6] || "";
  if (!p) return null;
  const method = m[3] || m[4] || "GET";
  return { method: METHOD_OF(method), path: p };
}

function javaRoute(m: RegExpExecArray): ExtractedRoute {
  return { method: m[1].toUpperCase().replace(/MAPPING$/, ""), path: m[3] };
}

function csRoute(m: RegExpExecArray): ExtractedRoute {
  const u = m[1].toUpperCase();
  return { method: u === "ROUTE" ? "GET" : u.replace(/^HTTP/, ""), path: m[3] };
}

function scanRoutes(content: string, config: RouteScanConfig): RouteMatch[] {
  const routes: RouteMatch[] = [];
  config.re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = config.re.exec(content)) !== null) {
    const hit = config.extract(m);
    if (hit) routes.push({ method: hit.method, path: hit.path, line: lineOf(content, m.index + m[0].length) });
  }
  return routes;
}

const JS_ROUTE_CONFIG: RouteScanConfig = { re: JS_ROUTE_RE, extract: simpleRoute };
const DART_ROUTE_CONFIG: RouteScanConfig = { re: DART_ROUTE_RE, extract: simpleRoute };
const ROUTE_SCANNERS = new Map<string, RouteScanConfig>([
  [".js", JS_ROUTE_CONFIG],
  [".jsx", JS_ROUTE_CONFIG],
  [".ts", JS_ROUTE_CONFIG],
  [".tsx", JS_ROUTE_CONFIG],
  [".mjs", JS_ROUTE_CONFIG],
  [".cjs", JS_ROUTE_CONFIG],
  [".py", { re: PY_ROUTE_RE, extract: pythonRoute }],
  [".go", { re: GO_ROUTE_RE, extract: goRoute }],
  [".rs", { re: RS_ROUTE_RE, extract: rustRoute }],
  [".java", { re: JAVA_ROUTE_RE, extract: javaRoute }],
  [".kt", { re: JAVA_ROUTE_RE, extract: javaRoute }],
  [".cs", { re: CS_ROUTE_RE, extract: csRoute }],
  [".dart", DART_ROUTE_CONFIG],
]);

/** Discover routes in one source file by its extension. */
export function findRoutesInFile(content: string, ext: string): RouteMatch[] {
  const config = ROUTE_SCANNERS.get(ext);
  return config ? scanRoutes(content, config) : [];
}
