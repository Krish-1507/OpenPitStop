import fs from "node:fs";
import path from "node:path";
import {
  commandExists,
  detectLanguage,
  safeExec,
  walkFiles,
  Language,
} from "./util.js";
import type { DependencyGraphResult } from "./types.js";

const JS_EXTS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];
const PY_EXTS = [".py"];
const GO_EXTS = [".go"];
const RUST_EXTS = [".rs"];

interface BuiltEdges {
  edges: Map<string, Set<string>>;
  lang: Language;
  engine: string;
}

/**
 * Build the file import graph for a repo. Prefers `madge` for JS/TS when it is
 * installed, otherwise falls back to a regex-based import scanner that works
 * for both JS/TS and Python. Returns null for unsupported (non JS/TS/Python) repos.
 */
function madgeGraph(repo: string, lang: Language): BuiltEdges | null {
  if (!commandExists("madge")) return null;
  const r = safeExec(
    "madge",
    [repo, "--json", "--circular", "--extensions", "ts,tsx,js,jsx"],
    repo,
    120000,
  );
  if (r.code !== 0 || !r.stdout) return null;
  try {
    const json = JSON.parse(r.stdout);
    const modules: Record<string, string[]> = json.modules ?? {};
    const edges = new Map<string, Set<string>>();
    for (const [from, deps] of Object.entries(modules)) {
      edges.set(from, new Set(deps));
    }
    return { edges, lang, engine: "madge" };
  } catch {
    /* fall through to regex */
    return null;
  }
}

export function buildEdges(repo: string): BuiltEdges | null {
  const lang = detectLanguage(repo);
  if (lang !== "js" && lang !== "python" && lang !== "go" && lang !== "rust") return null;

  if (lang === "js") {
    const madge = madgeGraph(repo, lang);
    if (madge) return madge;
  }
  if (lang === "go") return { edges: goGraph(repo), lang, engine: "go-imports" };
  if (lang === "rust") return { edges: rustGraph(repo), lang, engine: "rust-mods" };
  const exts = lang === "js" ? JS_EXTS : PY_EXTS;
  return { edges: regexGraph(repo, exts, lang), lang, engine: "regex" };
}

export function analyzeDependencyGraph(repo: string): DependencyGraphResult {
  const built = buildEdges(repo);
  if (!built) {
    return {
      status: "skipped",
      note: "not a JS/TS, Python, Go or Rust repo",
      files: 0,
      circular: [],
      mostDependedOn: [],
      orphans: [],
    };
  }
  return finalizeGraph(built.edges, repo, built.engine);
}

function finalizeGraph(
  edges: Map<string, Set<string>>,
  repo: string,
  engine: string,
): DependencyGraphResult {
  const circular = findCycles(edges);
  const inCount = new Map<string, number>();
  for (const deps of edges.values()) {
    for (const d of deps) inCount.set(d, (inCount.get(d) ?? 0) + 1);
  }
  const mostDependedOn = [...inCount.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([file, count]) => ({ file: path.relative(repo, file), count }));
  // Orphans = files not reachable from any entry root (in-degree 0 node),
  // i.e. truly disconnected modules. Entry points themselves are roots.
  const roots = [...edges.keys()].filter((n) => (inCount.get(n) ?? 0) === 0);
  const visited = new Set<string>();
  const queue = [...roots];
  while (queue.length) {
    const n = queue.pop() as string;
    if (visited.has(n)) continue;
    visited.add(n);
    for (const d of edges.get(n) ?? []) if (!visited.has(d)) queue.push(d);
  }
  const orphans = [...edges.keys()]
    .filter((n) => !visited.has(n))
    .map((n) => path.relative(repo, n));

  return {
    status: "ok",
    engine,
    files: edges.size,
    circular,
    mostDependedOn,
    orphans,
  };
}

function regexGraph(
  repo: string,
  exts: string[],
  lang: Language,
): Map<string, Set<string>> {
  const files = walkFiles(repo, exts);
  const fileSet = new Set(files);
  const edges = new Map<string, Set<string>>();
  for (const f of files) edges.set(f, new Set());

  const re =
    lang === "python"
      ? /^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))/gm
      : /(?:import|export)[\s\S]*?from\s*['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\)/g;

  for (const f of files) {
    let content: string;
    try {
      content = fs.readFileSync(f, "utf8");
    } catch {
      continue;
    }
    const dir = path.dirname(f);
    const matches = content.matchAll(re);
    for (const m of matches) {
      const spec = (m[1] || m[2] || "").trim();
      if (!spec) continue;
      let resolved: string | null = null;
      if (lang === "python") {
        resolved = spec.startsWith(".")
          ? resolvePythonRelative(dir, spec)
          : resolvePythonAbs(repo, spec, fileSet);
      } else if (spec.startsWith(".")) {
        resolved = resolveJsRelative(dir, spec, fileSet);
      }
      if (resolved && edges.has(resolved)) edges.get(f)?.add(resolved);
    }
  }
  return edges;
}

function resolveJsRelative(
  dir: string,
  spec: string,
  fileSet: Set<string>,
): string | null {
  const base = path.resolve(dir, spec);
  const ext = path.extname(base);
  const stem = ext ? base.slice(0, -ext.length) : base;
  const exts = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];
  // An explicit non-JS extension (for example ./brand.json) is not a TypeScript
  // module. Falling back to brand.ts would invent a self-import that does not exist.
  if (ext && !exts.includes(ext)) return fileSet.has(base) ? base : null;
  const candidates: string[] = [...exts.map((e) => stem + e)];
  for (const e of exts) {
    candidates.push(path.join(stem, "index" + e));
  }
  for (const c of candidates) if (fileSet.has(c)) return c;
  return null;
}

function resolvePythonRelative(dir: string, spec: string): string | null {
  const dots = spec.match(/^\.+/)?.[0].length ?? 0;
  const rest = spec.slice(dots).split(".").filter(Boolean);
  let base = dir;
  for (let i = 0; i < dots - 1; i++) base = path.dirname(base);
  const resolved = path.resolve(base, ...rest);
  const target = resolved + ".py";
  const pkg = path.join(resolved, "__init__.py");
  if (fs.existsSync(target)) return target;
  if (fs.existsSync(pkg)) return pkg;
  return null;
}

function resolvePythonAbs(
  repo: string,
  spec: string,
  fileSet: Set<string>,
): string | null {
  const parts = spec.split(".");
  const mod = parts[parts.length - 1];
  const candidates = [
    path.join(repo, ...parts) + ".py",
    path.join(repo, ...parts, "__init__.py"),
    path.join(repo, ...parts.slice(0, -1), mod) + ".py",
  ];
  for (const c of candidates) if (fileSet.has(c)) return c;
  return null;
}


function readGoModulePath(repo: string): string | null {
  try {
    const m = fs.readFileSync(path.join(repo, "go.mod"), "utf8").match(/^\s*module\s+(\S+)/m);
    return m?.[1] ?? null;
  } catch {
    return null;
  }
}

function goImportSpecs(content: string): string[] {
  const specs: string[] = [];
  for (const block of content.matchAll(/^\s*import\s*\(([\s\S]*?)^\s*\)/gm)) {
    for (const m of block[1].matchAll(/["\x60]([^"\x60]+)["\x60]/g)) specs.push(m[1]);
  }
  for (const m of content.matchAll(/^\s*import\s+(?:(?:[._A-Za-z][\w]*)\s+)?["\x60]([^"\x60]+)["\x60]/gm)) {
    specs.push(m[1]);
  }
  return specs;
}

/**
 * Local Go import edges. Go decides imports by package path, not by relative
 * file path: an import under the go.mod module path maps to a directory and
 * every .go file in it is a dependency. Standard-library and third-party
 * imports produce no local edge and therefore no false circularity.
 */
function goGraph(repo: string): Map<string, Set<string>> {
  const files = walkFiles(repo, GO_EXTS);
  const edges = new Map<string, Set<string>>();
  for (const f of files) edges.set(f, new Set());
  const modulePath = readGoModulePath(repo);
  if (!modulePath) return edges;
  const byDir = new Map<string, string[]>();
  for (const f of files) {
    const dir = path.dirname(f);
    const list = byDir.get(dir) ?? [];
    list.push(f);
    byDir.set(dir, list);
  }
  for (const f of files) {
    let content: string;
    try {
      content = fs.readFileSync(f, "utf8");
    } catch {
      continue;
    }
    for (const spec of goImportSpecs(content)) {
      if (spec !== modulePath && !spec.startsWith(modulePath + "/")) continue;
      const rest = spec.slice(modulePath.length).replace(/^\/+/, "");
      const targetDir = rest ? path.resolve(repo, rest) : path.resolve(repo);
      for (const target of byDir.get(targetDir) ?? []) {
        if (target !== f) edges.get(f)?.add(target);
      }
    }
  }
  return edges;
}

function rustCandidates(base: string, parts: string[]): string[] {
  const out: string[] = [];
  for (let i = parts.length; i >= 1; i--) {
    const stem = path.join(base, ...parts.slice(0, i));
    out.push(stem + ".rs", path.join(stem, "mod.rs"));
  }
  return out;
}

function rustSrcRootFor(repo: string, file: string): string {
  let dir = path.dirname(file);
  while (dir.startsWith(repo) && dir !== path.dirname(dir)) {
    if (path.basename(dir) === "src") return dir;
    const nested = path.join(dir, "src");
    if (fs.existsSync(nested) && fs.statSync(nested).isDirectory()) return nested;
    dir = path.dirname(dir);
  }
  return repo;
}

/**
 * Rust module edges from mod declarations and use paths. Rust modules are not
 * files by default: a "mod util;" declaration from main.rs resolves util.rs or
 * util/mod.rs, and a "use crate::a::b" path resolves the same way. Path
 * attributes are honored. Macro-generated modules are invisible, which the
 * language docs disclose.
 */
type RustEdgeAdder = (from: string, target: string) => void;

function collectRustPathAttributes(
  file: string,
  content: string,
  dir: string,
  add: RustEdgeAdder,
): void {
  for (const m of content.matchAll(/#\s*\[\s*path\s*=\s*"([^"]+)"\s*\]\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;/g)) {
    add(file, path.resolve(dir, m[1]));
  }
}

function collectRustModDecls(
  file: string,
  content: string,
  dir: string,
  add: RustEdgeAdder,
): void {
  for (const m of content.matchAll(/^\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;/gm)) {
    for (const candidate of [path.join(dir, m[1] + ".rs"), path.join(dir, m[1], "mod.rs")]) {
      add(file, candidate);
    }
  }
}

function collectRustCrateUses(
  file: string,
  content: string,
  srcRoot: string,
  add: RustEdgeAdder,
): void {
  for (const m of content.matchAll(/^\s*(?:pub(?:\s*\([^)]*\))?\s+)?use\s+crate\s*::\s*([A-Za-z_][A-Za-z0-9_:]*)/gm)) {
    const parts = m[1].split("::").filter(Boolean);
    for (const candidate of rustCandidates(srcRoot, parts)) add(file, candidate);
  }
}

function collectRustSuperUses(
  file: string,
  content: string,
  dir: string,
  add: RustEdgeAdder,
): void {
  for (const m of content.matchAll(/^\s*(?:pub(?:\s*\([^)]*\))?\s+)?use\s+((?:super\s{0,8}::\s{0,8}){1,32})([A-Za-z_][A-Za-z0-9_:]*)/gm)) {
    const levels = (m[1].match(/super/g) ?? []).length;
    let base = dir;
    for (let i = 0; i < levels; i++) base = path.dirname(base);
    for (const candidate of rustCandidates(base, m[2].split("::").filter(Boolean))) {
      add(file, candidate);
    }
  }
}

function collectRustSelfUses(
  file: string,
  content: string,
  dir: string,
  add: RustEdgeAdder,
): void {
  for (const m of content.matchAll(/^\s*(?:pub(?:\s*\([^)]*\))?\s+)?use\s+self\s*::\s*([A-Za-z_][A-Za-z0-9_:]*)/gm)) {
    for (const candidate of rustCandidates(dir, m[1].split("::").filter(Boolean))) {
      add(file, candidate);
    }
  }
}

function rustGraph(repo: string): Map<string, Set<string>> {
  const files = walkFiles(repo, RUST_EXTS);
  const fileSet = new Set(files);
  const edges = new Map<string, Set<string>>();
  for (const f of files) edges.set(f, new Set());
  const add = (from: string, target: string) => {
    if (target !== from && fileSet.has(target)) edges.get(from)?.add(target);
  };
  for (const f of files) {
    let content: string;
    try {
      content = fs.readFileSync(f, "utf8");
    } catch {
      continue;
    }
    const dir = path.dirname(f);
    collectRustPathAttributes(f, content, dir, add);
    collectRustModDecls(f, content, dir, add);
    const srcRoot = rustSrcRootFor(repo, f);
    collectRustCrateUses(f, content, srcRoot, add);
    collectRustSuperUses(f, content, dir, add);
    collectRustSelfUses(f, content, dir, add);
  }
  return edges;
}

export function findCycles(edges: Map<string, Set<string>>): string[][] {
  const WHITE = 0;
  const GRAY = 1;
  const BLACK = 2;
  const color = new Map<string, number>();
  for (const n of edges.keys()) color.set(n, WHITE);
  const stack: string[] = [];
  const cycles: string[][] = [];

  const dfs = (u: string) => {
    color.set(u, GRAY);
    stack.push(u);
    for (const v of edges.get(u) ?? []) {
      if (!edges.has(v)) continue;
      if (color.get(v) === GRAY) {
        const idx = stack.indexOf(v);
        if (idx !== -1) cycles.push([...stack.slice(idx), v]);
      } else if (color.get(v) === WHITE) {
        dfs(v);
      }
    }
    stack.pop();
    color.set(u, BLACK);
  };

  for (const n of edges.keys()) if (color.get(n) === WHITE) dfs(n);

  const seen = new Set<string>();
  const dedup: string[][] = [];
  for (const c of cycles) {
    const key = [...new Set(c)].sort().join("|");
    if (!seen.has(key)) {
      seen.add(key);
      dedup.push(c);
    }
  }
  return dedup;
}
