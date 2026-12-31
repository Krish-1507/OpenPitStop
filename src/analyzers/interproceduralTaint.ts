import fs from "node:fs";
import path from "node:path";
import { parse } from "@babel/parser";
import { walkFiles } from "./util.js";
import { filterSourceFiles } from "./precision.js";
import {
  FRAMEWORK_REQUEST_TYPE_RE,
  isSanitizerCallee,
  NON_REQUEST_TYPE_RE,
  REQUEST_OBJECT_NAMES,
} from "./frameworkModels.js";
import { moduleBasename } from "./securityPatterns.js";
import { sinkRuleFor, type SinkSeverity } from "./securitySinks.js";
import type { ScanIssue } from "./types.js";

/**
 * interproceduralTaint.ts - bounded taint analysis for JavaScript/TypeScript.
 *
 * The line rules in securityStatic.ts only see a sink and its immediate
 * arguments. That misses two real shapes: a request value assigned to a local
 * and passed to a helper, and a helper imported from another file that reaches
 * the sink. This pass parses a bounded set of files with Babel, builds a call
 * graph over local/imported functions, and propagates "request-derived" taint
 * through assignments, arguments and return values until it reaches a sink.
 *
 * It is deliberately bounded, and the report says so:
 * - no TypeScript type checker, no property/model resolution, no dynamic calls;
 * - only direct relative imports and CommonJS requires are followed;
 * - calls through callbacks, DI containers, eval and string-built names are
 * invisible;
 * - a finding is an indicated lead, not proof of exploitability.
 *
 * Source seeding is deliberately not identifier-global: a local named `request`
 * is not a source. Parameters are seeded when their TypeScript/Flow annotation
 * is a framework request type, or when an exported handler follows the common
 * untyped `(req, res)` convention. Renamed untyped handlers should be typed or
 * routed through the type-aware pass.
 *
 * The engine is conservative in the direction of reporting: once a parameter
 * or return value is tainted, it stays tainted for the run. That can over-flag
 * unreachable branches, which is why the finding text says "indicated".
 */

const CODE_EXTS = new Set([".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"]);
const MAX_FILES = 240;
const MAX_BYTES = 256 * 1024;
const MAX_PASSES = 8;

const HANDLER_REQUEST_NAMES = new Set<string>(REQUEST_OBJECT_NAMES);

interface ImportRef {
  file: string;
  name: string;
}

interface FuncInfo {
  id: string;
  abs: string;
  file: string;
  name: string;
  params: string[];
  node: any;
}

interface ParsedFile {
  abs: string;
  rel: string;
  ast: any;
  imports: Map<string, ImportRef>;
  namespaces: Map<string, string>;
  locals: Map<string, string>;
  exports: Map<string, string>;
}

interface SinkHit {
  category: string;
  severity: SinkSeverity;
  file: string;
  line: number;
  sink: string;
  detail: string;
  fix: string;
}

function walk(node: any, visit: (node: any) => void): void {
  if (!node || typeof node !== "object") return;
  if (typeof node.type === "string") visit(node);
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) for (const child of value) walk(child, visit);
    else if (value && typeof value === "object" && "type" in (value as object)) walk(value, visit);
  }
}

function lineOf(node: any): number {
  return node?.loc?.start?.line ?? 1;
}

function propertyName(node: any): string {
  if (!node) return "";
  if (node.type === "Identifier") return node.name;
  if (node.type === "StringLiteral") return node.value;
  if (node.type === "PrivateName") return node.id?.name ?? "";
  return "";
}

function requiredModule(node: any): string | null {
  if (node?.type !== "CallExpression" || node.callee?.type !== "Identifier" || node.callee.name !== "require") {
    return null;
  }
  const arg = node.arguments?.[0];
  if (arg?.type !== "StringLiteral" || typeof arg.value !== "string") return null;
  return moduleBasename(arg.value);
}

function calleePath(node: any): string {
  if (!node) return "";
  if (node.type === "Identifier") return node.name;
  if (node.type === "ThisExpression") return "this";
  if (node.type === "CallExpression") return requiredModule(node) ?? "";
  if (node.type === "MemberExpression" || node.type === "OptionalMemberExpression") {
    const object = calleePath(node.object);
    const property = propertyName(node.property);
    if (object && property) return object + "." + property;
    if (object) return object;
    return property ? "." + property : "";
  }
  return "";
}

function resolveRelative(repo: string, fromFile: string, spec: string): string | null {
  if (!spec.startsWith(".")) return null;
  const base = path.resolve(path.dirname(fromFile), spec);
  const ext = path.extname(base);
  const stem = ext && CODE_EXTS.has(ext) ? base.slice(0, -ext.length) : base;
  for (const candidate of [
    ...[".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"].map((e) => stem + e),
    ...[".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"].map((e) => path.join(stem, "index" + e)),
  ]) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return path.resolve(candidate);
  }
  return null;
}

function parseFiles(repo: string): Map<string, ParsedFile> {
  const out = new Map<string, ParsedFile>();
  for (const file of filterSourceFiles(repo, walkFiles(repo, [...CODE_EXTS])).slice(0, MAX_FILES)) {
    let content: string;
    try {
      const st = fs.statSync(file);
      if (st.size > MAX_BYTES) continue;
      content = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    let ast: any;
    try {
      ast = parse(content, {
        sourceType: "unambiguous",
        errorRecovery: true,
        plugins: ["typescript", "jsx", "decorators-legacy", "classProperties", "importAttributes"],
      });
    } catch {
      continue;
    }
    const rel = path.relative(repo, file).replace(/\\/g, "/");
    out.set(path.resolve(file), {
      abs: path.resolve(file),
      rel,
      ast,
      imports: new Map(),
      namespaces: new Map(),
      locals: new Map(),
      exports: new Map(),
    });
  }
  return out;
}

function readImports(files: Map<string, ParsedFile>): void {
  for (const [abs, file] of files) {
    const requireSpec = (node: any): string | null => {
      if (
        node?.type === "CallExpression" &&
        node.callee?.name === "require" &&
        typeof node.arguments?.[0]?.value === "string"
      ) {
        return node.arguments[0].value;
      }
      return null;
    };
    const addImport = (local: string, spec: string, name: string) => {
      const target = resolveRelative(".", abs, spec);
      if (!target || !files.has(target)) return;
      file.imports.set(local, { file: path.resolve(target), name });
    };
    const addNamespace = (local: string, spec: string) => {
      const target = resolveRelative(".", abs, spec);
      if (!target || !files.has(target)) return;
      file.namespaces.set(local, path.resolve(target));
    };

    walk(file.ast, (node) => {
      if (node.type === "ImportDeclaration") {
        const spec = String(node.source?.value ?? "");
        for (const s of node.specifiers ?? []) {
          if (s.type === "ImportDefaultSpecifier") addImport(s.local.name, spec, "default");
          else if (s.type === "ImportNamespaceSpecifier") addNamespace(s.local.name, spec);
          else if (s.type === "ImportSpecifier") addImport(s.local.name, spec, propertyName(s.imported) || "default");
        }
      }
    });
    walk(file.ast, (node) => {
      if (node.type !== "VariableDeclarator") return;
      const spec = requireSpec(node.init);
      if (spec && node.id?.type === "Identifier") {
        addNamespace(node.id.name, spec);
        return;
      }
      if (node.id?.type === "ObjectPattern") {
        const rhs = node.init;
        const s = requireSpec(rhs);
        if (!s) return;
        for (const prop of node.id.properties ?? []) {
          if (prop.type !== "ObjectProperty") continue;
          const local = propertyName(prop.value);
          const imported = propertyName(prop.key);
          if (local && imported) addImport(local, s, imported);
        }
      }
      const member = node.init;
      if (member?.type === "MemberExpression" && node.id?.type === "Identifier") {
        const s = requireSpec(member.object);
        const imported = propertyName(member.property);
        if (s && imported) addImport(node.id.name, s, imported);
      }
    });
  }
}

function isFunction(node: any): boolean {
  return (
    node?.type === "FunctionDeclaration" ||
    node?.type === "FunctionExpression" ||
    node?.type === "ArrowFunctionExpression"
  );
}

function paramsOf(node: any): string[] {
  return (node.params ?? []).map((p: any) => {
    const target = p?.type === "AssignmentPattern" ? p.left : p?.type === "TSParameterProperty" ? p.parameter : p;
    return target?.type === "Identifier" ? target.name : "";
  });
}

function typeNameOf(node: any): string {
  if (!node) return "";
  if (node.type === "Identifier") return String(node.name ?? "");
  if (node.type === "TSQualifiedName") {
    const left = typeNameOf(node.left);
    const right = String(node.right?.name ?? "");
    return left && right ? left + "." + right : left || right;
  }
  if (node.type === "TSTypeReference" || node.type === "TSExpressionWithTypeArguments") {
    return typeNameOf(node.typeName ?? node.expression);
  }
  if (node.type === "GenericTypeAnnotation") return typeNameOf(node.id);
  if (node.type === "NullableTypeAnnotation") return typeNameOf(node.typeAnnotation);
  return "";
}

function requestTypeNameOfParam(param: any): string {
  const typeNode = param?.typeAnnotation?.typeAnnotation ?? param?.typeAnnotation;
  const name = typeNameOf(typeNode);
  return FRAMEWORK_REQUEST_TYPE_RE.test(name) && !NON_REQUEST_TYPE_RE.test(name) ? name : "";
}

function ensureFunction(
  file: ParsedFile,
  node: any,
  name: string,
  functions: Map<string, FuncInfo>,
  nodeIds: WeakMap<object, string>,
): string | null {
  if (!isFunction(node)) return null;
  const existing = nodeIds.get(node);
  if (existing && functions.has(existing)) {
    if (name) file.locals.set(name, existing);
    return existing;
  }
  const id = file.rel + "::" + name + "::" + lineOf(node) + "::" + functions.size;
  functions.set(id, { id, abs: file.abs, file: file.rel, name: name || "anonymous", params: paramsOf(node), node });
  nodeIds.set(node, id);
  if (name) file.locals.set(name, id);
  return id;
}

function collectFunctions(files: Map<string, ParsedFile>): {
  functions: Map<string, FuncInfo>;
  nodeIds: WeakMap<object, string>;
} {
  const functions = new Map<string, FuncInfo>();
  const nodeIds = new WeakMap<object, string>();
  for (const file of files.values()) {
    walk(file.ast, (node) => {
      if (node.type === "FunctionDeclaration" && node.id?.name) {
        ensureFunction(file, node, node.id.name, functions, nodeIds);
      } else if (node.type === "VariableDeclarator" && node.id?.type === "Identifier" && isFunction(node.init)) {
        ensureFunction(file, node.init, node.id.name, functions, nodeIds);
      } else if (node.type === "AssignmentExpression") {
        const left = calleePath(node.left);
        const name = /(?:^|\.)(?:module\.)?exports\.([A-Za-z_$][\w$]*)$/.exec(left)?.[1];
        if (!name) return;
        if (isFunction(node.right)) ensureFunction(file, node.right, name, functions, nodeIds);
        else if (node.right?.type === "Identifier") {
          const parent = file.locals.get(node.right.name);
          if (parent) file.locals.set(name, parent);
        }
      }
    });
  }
  return { functions, nodeIds };
}

function resolveTarget(files: Map<string, ParsedFile>, absFile: string, spec: string): ParsedFile | null {
  const target = resolveRelative(".", absFile, spec);
  return target ? (files.get(target) ?? null) : null;
}

function collectExports(
  files: Map<string, ParsedFile>,
  functions: Map<string, FuncInfo>,
  nodeIds: WeakMap<object, string>,
): void {
  for (const [abs, file] of files) {
    const add = (name: string, localOrId: string) => {
      const id = file.locals.get(localOrId) ?? localOrId;
      if (functions.has(id)) file.exports.set(name, id);
    };
    walk(file.ast, (node) => {
      if (node.type === "ExportNamedDeclaration") {
        if (node.source) {
          const target = resolveTarget(files, abs, String(node.source.value ?? ""));
          if (!target) return;
          for (const s of node.specifiers ?? []) {
            const imported = propertyName(s.local);
            const exported = propertyName(s.exported) || imported;
            const id = target.exports.get(imported);
            if (id) file.exports.set(exported, id);
          }
          return;
        }
        if (node.declaration?.type === "FunctionDeclaration" && node.declaration.id?.name) {
          add(node.declaration.id.name, node.declaration.id.name);
        } else if (node.declaration?.type === "VariableDeclaration") {
          for (const d of node.declaration.declarations ?? []) {
            if (d.id?.type === "Identifier" && isFunction(d.init)) {
              const id = ensureFunction(file, d.init, d.id.name, functions, nodeIds);
              if (id) file.exports.set(d.id.name, id);
            }
          }
        }
        for (const s of node.specifiers ?? []) {
          const local = propertyName(s.local);
          const exported = propertyName(s.exported) || local;
          add(exported, local);
        }
      } else if (node.type === "ExportDefaultDeclaration") {
        const decl = node.declaration;
        if (isFunction(decl)) {
          const name = decl.id?.name ?? "default";
          const id = ensureFunction(file, decl, name, functions, nodeIds);
          if (id) file.exports.set("default", id);
        } else if (decl?.type === "Identifier") {
          add("default", decl.name);
        }
      } else if (node.type === "AssignmentExpression") {
        const left = calleePath(node.left);
        if (left === "module.exports" && node.right?.type === "ObjectExpression") {
          for (const prop of node.right.properties ?? []) {
            if (prop.type !== "ObjectProperty") continue;
            const exported = propertyName(prop.key);
            if (!exported) continue;
            if (prop.value?.type === "Identifier") add(exported, prop.value.name);
            else if (isFunction(prop.value)) {
              const id = ensureFunction(file, prop.value, exported, functions, nodeIds);
              if (id) file.exports.set(exported, id);
            }
          }
          return;
        }
        if (left === "module.exports" && isFunction(node.right)) {
          const id = ensureFunction(file, node.right, "default", functions, nodeIds);
          if (id) file.exports.set("default", id);
          return;
        }
        const m = /^(?:module\.)?exports\.([A-Za-z_$][\w$]*)$/.exec(left);
        if (!m) return;
        if (isFunction(node.right)) {
          const id = ensureFunction(file, node.right, m[1], functions, nodeIds);
          if (id) file.exports.set(m[1], id);
        } else if (node.right?.type === "Identifier") {
          add(m[1], node.right.name);
        }
      }
    });
  }
}

interface State {
  file: ParsedFile;
  fn: FuncInfo;
  params: Set<string>;
  vars: Map<string, boolean>;
  hits: SinkHit[];
  /** Nested callbacks inline their body but must not change the outer return fact. */
  suppressReturn?: boolean;
  /** Set by analyzeFunction so expression evaluation can inline callback bodies. */
  visitFunction?: (node: any) => void;
}

interface Engine {
  files: Map<string, ParsedFile>;
  functions: Map<string, FuncInfo>;
  paramTaint: Map<string, Set<number>>;
  returnTaint: Set<string>;
}

function resolveCall(engine: Engine, file: ParsedFile, callee: any): FuncInfo | null {
  const direct = calleePath(callee);
  if (!direct) return null;
  const parts = direct.split(".");
  const first = parts[0];
  const localId = first ? file.locals.get(first) : undefined;
  const importId = first ? file.imports.get(first) : undefined;
  const imported = importId ? engine.files.get(importId.file) : undefined;
  let target: { file: ParsedFile; name: string } | null = null;
  if (parts.length === 1) {
    if (localId) target = { file, name: "" };
    else if (importId && imported) target = { file: imported, name: importId.name };
  } else if (parts.length === 2) {
    const namespaceFile = file.namespaces.get(first);
    const namespaceTarget = namespaceFile ? engine.files.get(namespaceFile) : undefined;
    if (namespaceTarget) target = { file: namespaceTarget, name: parts[1] };
    else if (first === "require") return null;
    else if (imported) target = { file: imported, name: parts[1] };
  }
  if (!target) return null;
  if (target.name === "") return localId ? (engine.functions.get(localId) ?? null) : null;
  const id = target.file.exports.get(target.name);
  return id ? (engine.functions.get(id) ?? null) : null;
}

function sinkFor(callee: any): ReturnType<typeof sinkRuleFor> {
  return sinkRuleFor(calleePath(callee));
}

function isTainted(node: any, state: State, engine: Engine): boolean {
  if (!node) return false;
  switch (node.type) {
    case "Identifier":
      return state.vars.get(node.name) === true || state.params.has(node.name);
    case "MemberExpression":
      return isTainted(node.object, state, engine);
    case "BinaryExpression":
    case "LogicalExpression":
      return isTainted(node.left, state, engine) || isTainted(node.right, state, engine);
    case "AssignmentExpression": {
      const value = isTainted(node.right, state, engine);
      if (value && node.left?.type === "Identifier") state.vars.set(node.left.name, true);
      return value;
    }
    case "TemplateLiteral":
      return (node.expressions ?? []).some((e: any) => isTainted(e, state, engine));
    case "TaggedTemplateExpression":
      return isTainted(node.tag, state, engine) || isTainted(node.quasi, state, engine);
    case "ConditionalExpression":
      return isTainted(node.consequent, state, engine) || isTainted(node.alternate, state, engine);
    case "SequenceExpression":
      return (
        (node.expressions ?? []).length > 0 && isTainted(node.expressions[node.expressions.length - 1], state, engine)
      );
    case "ObjectExpression":
      return (node.properties ?? []).some((p: any) =>
        p.type === "SpreadElement" ? isTainted(p.argument, state, engine) : isTainted(p.value, state, engine),
      );
    case "ArrayExpression":
      return (node.elements ?? []).some((e: any) => e && isTainted(e, state, engine));
    case "AwaitExpression":
    case "YieldExpression":
    case "UnaryExpression":
    case "SpreadElement":
    case "TSAsExpression":
    case "TSTypeAssertion":
    case "TypeCastExpression":
    case "ParenthesizedExpression":
    case "ChainExpression":
      return isTainted(node.argument ?? node.expression, state, engine);
    case "NewExpression":
      return (node.arguments ?? []).some((a: any) => isTainted(a, state, engine));
    case "FunctionDeclaration":
    case "FunctionExpression":
    case "ArrowFunctionExpression":
      state.visitFunction?.(node);
      return false;
    case "CallExpression":
    case "OptionalCallExpression": {
      const callee = node.callee;
      const args = node.arguments ?? [];
      if (isSanitizerCallee(calleePath(callee))) {
        args.forEach((a: any) => isTainted(a, state, engine));
        return false;
      }
      const rule = sinkFor(callee);
      let argTainted: boolean[] = [];
      if (rule) {
        argTainted = args.map((a: any) => isTainted(a, state, engine));
      } else {
        // Callbacks are usually passed to framework APIs the engine cannot resolve.
        // Walk every argument anyway so nested function bodies are analyzed.
        args.forEach((a: any) => isTainted(a, state, engine));
      }
      if (rule && argTainted[rule.arg] === true) {
        state.hits.push({
          category: rule.category,
          severity: rule.severity,
          file: state.file.rel,
          line: lineOf(node),
          sink: calleePath(callee),
          detail: rule.what,
          fix: rule.fix,
        });
      }
      const target = resolveCall(engine, state.file, callee);
      if (target) {
        const existing = engine.paramTaint.get(target.id) ?? new Set<number>();
        args.forEach((arg: any, i: number) => {
          const tainted = argTainted[i] ?? isTainted(arg, state, engine);
          if (tainted) existing.add(i);
        });
        if (existing.size) engine.paramTaint.set(target.id, existing);
        return engine.returnTaint.has(target.id);
      }
      if (callee?.type === "Identifier" && ["String", "Number", "Boolean"].includes(callee.name)) {
        return isTainted(args[0], state, engine);
      }
      return false;
    }
    default:
      return false;
  }
}

function analyzeFunction(engine: Engine, fn: FuncInfo): { hits: SinkHit[]; returns: boolean } {
  const file = engine.files.get(fn.abs);
  if (!file) return { hits: [], returns: false };
  const taintedParams = engine.paramTaint.get(fn.id) ?? new Set<number>();
  let state: State = {
    file,
    fn,
    params: new Set(fn.params.filter((name, i) => name && taintedParams.has(i))),
    vars: new Map(),
    hits: [],
  };
  let returns = false;
  const taint = (node: any): boolean => isTainted(node, state, engine);

  const bindPattern = (pattern: any, valueTainted: boolean) => {
    if (!pattern) return;
    if (pattern.type === "Identifier") {
      if (valueTainted) state.vars.set(pattern.name, true);
    } else if (pattern.type === "ObjectPattern") {
      for (const p of pattern.properties ?? []) {
        const target = p.type === "RestElement" ? p.argument : (p.value ?? p.key);
        bindPattern(target, valueTainted);
      }
    } else if (pattern.type === "ArrayPattern") {
      for (const el of pattern.elements ?? []) bindPattern(el, valueTainted);
    } else if (pattern.type === "AssignmentPattern") {
      bindPattern(pattern.left, valueTainted);
    } else if (pattern.type === "RestElement") {
      bindPattern(pattern.argument, valueTainted);
    }
  };

  state.visitFunction = (node: any) => {
    const nestedParams = new Set(state.params);
    for (const p of paramsOf(node)) nestedParams.delete(p);
    const saved = state;
    state = { ...state, params: nestedParams, suppressReturn: true };
    visit(node.body);
    state = saved;
  };

  const visit = (node: any): void => {
    if (!node || typeof node !== "object") return;
    switch (node.type) {
      case "BlockStatement":
      case "Program":
        for (const s of node.body ?? []) visit(s);
        return;
      case "VariableDeclaration":
        for (const d of node.declarations ?? []) {
          const t = d.init ? taint(d.init) : false;
          if (d.id?.type === "Identifier") {
            if (t) state.vars.set(d.id.name, true);
          } else bindPattern(d.id, t);
        }
        return;
      case "ExpressionStatement":
        taint(node.expression);
        return;
      case "ReturnStatement":
        if (node.argument) {
          const t = taint(node.argument);
          if (t && !state.suppressReturn) returns = true;
        }
        return;
      case "IfStatement":
        taint(node.test);
        visit(node.consequent);
        if (node.alternate) visit(node.alternate);
        return;
      case "ForStatement":
        visit(node.init);
        taint(node.test);
        visit(node.update);
        visit(node.body);
        return;
      case "ForInStatement":
      case "ForOfStatement": {
        const t = taint(node.right);
        if (node.left?.type === "VariableDeclaration") {
          for (const d of node.left.declarations ?? []) {
            const target = d.id?.type === "Identifier" ? d.id : d.id?.declarations?.[0]?.id;
            if (target?.type === "Identifier" && t) state.vars.set(target.name, true);
          }
        } else if (node.left?.type === "Identifier" && t) state.vars.set(node.left.name, true);
        visit(node.body);
        return;
      }
      case "WhileStatement":
      case "DoWhileStatement":
        taint(node.test);
        visit(node.body);
        return;
      case "SwitchStatement":
        taint(node.discriminant);
        for (const c of node.cases ?? []) {
          taint(c.test);
          for (const s of c.consequent ?? []) visit(s);
        }
        return;
      case "TryStatement":
        visit(node.block);
        if (node.handler) visit(node.handler.body);
        if (node.finalizer) visit(node.finalizer);
        return;
      case "ThrowStatement":
        taint(node.argument);
        return;
      case "LabeledStatement":
        visit(node.body);
        return;
      case "FunctionDeclaration":
      case "FunctionExpression":
      case "ArrowFunctionExpression":
        // Callbacks and nested helpers capture outer variables. Inline their body
        // with the same taint map so a request value assigned inside a callback
        // still flows to a sink; their returns must not taint the outer return.
        state.visitFunction?.(node);
        return;
      case "ClassDeclaration":
      case "ClassExpression":
        return;
      default:
        taint(node);
        return;
    }
  };

  visit(fn.node.body);
  return { hits: state.hits, returns };
}

/**
 * Analyze JS/TS for request-derived values that cross a function boundary and
 * reach an open redirect, SSRF, command or filesystem sink. Returns [] for
 * non-JS repos and for sources that cannot be parsed.
 */
export function analyzeInterproceduralTaint(repo: string): ScanIssue[] {
  const files = parseFiles(repo);
  if (files.size === 0) return [];
  readImports(files);
  const { functions, nodeIds } = collectFunctions(files);
  collectExports(files, functions, nodeIds);
  const engine: Engine = { files, functions, paramTaint: new Map(), returnTaint: new Set() };
  const hits = new Map<string, SinkHit>();

  const seedParam = (fn: FuncInfo, index: number): void => {
    if (index < 0 || index >= fn.params.length) return;
    const set = engine.paramTaint.get(fn.id) ?? new Set<number>();
    set.add(index);
    engine.paramTaint.set(fn.id, set);
  };
  for (const fn of functions.values()) {
    (fn.node.params ?? []).forEach((param: any, index: number) => {
      if (requestTypeNameOfParam(param)) seedParam(fn, index);
    });
  }
  for (const file of files.values()) {
    for (const id of new Set(file.exports.values())) {
      const fn = functions.get(id);
      if (!fn) continue;
      fn.params.forEach((name, index) => {
        if (HANDLER_REQUEST_NAMES.has(name)) seedParam(fn, index);
      });
    }
  }

  for (let pass = 0; pass < MAX_PASSES; pass++) {
    const before = [...engine.paramTaint.values()].reduce((n, set) => n + set.size, 0) + engine.returnTaint.size;
    for (const fn of functions.values()) {
      const result = analyzeFunction(engine, fn);
      for (const hit of result.hits) hits.set(hit.category + "|" + hit.file + "|" + hit.line, hit);
      if (result.returns) engine.returnTaint.add(fn.id);
    }
    const after = [...engine.paramTaint.values()].reduce((n, set) => n + set.size, 0) + engine.returnTaint.size;
    if (after === before) break;
  }

  return [...hits.values()]
    .sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.category.localeCompare(b.category))
    .map((hit) => ({
      type: "code",
      category: hit.category,
      severity: hit.severity,
      file: hit.file,
      line: hit.line,
      description:
        "[indicated] bounded cross-function taint: a request-derived value reaches the " +
        hit.detail +
        " at " +
        hit.sink +
        " through an assignment/argument path. " +
        "An attacker can influence this sink; confirm the reachable route before treating it as exploitable.",
      fix: hit.fix,
    }));
}
