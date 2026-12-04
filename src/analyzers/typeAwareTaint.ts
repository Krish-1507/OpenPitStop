import fs from "node:fs";
import path from "node:path";
import { walkFiles } from "./util.js";
import { sinkRuleFor, type SinkRule } from "./securitySinks.js";
import type { ScanIssue } from "./types.js";

/**
 * typeAwareTaint.ts - a bounded taint pass driven by the TypeScript checker.
 *
 * The Babel pass resolves names and relative imports heuristically. This pass
 * asks the TypeScript compiler for the symbol and declared type behind every
 * parameter, call and import, so a request argument renamed to `httpReq` still
 * counts as a source and a helper imported through a re-export still resolves.
 *
 * Bounds and honest limits:
 * - at most 180 source files enter the program and each is read once;
 * - only symbols TypeScript can resolve are followed; dynamic dispatch, DI
 *   containers, eval, string-built names and untyped CommonJS assignments are
 *   invisible unless the Babel pass catches them;
 * - explicit numeric coercion (Number, parseInt, parseFloat, arithmetic) is
 *   treated as non-injectable for SQL, shell, path and redirect sinks, because
 *   the runtime value is a number/boolean (or NaN). Numeric values stay
 *   relevant for SSRF, where a port/path can still be attacker-controlled;
 * - type annotations alone are not treated as validation: a `count: number`
 *   field is not trusted unless the code actually coerces it;
 * - a finding is an indicated lead, not proof of exploitability.
 */

const CODE_EXTS = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
const MAX_FILES = 180;
const MAX_BYTES = 256 * 1024;
const MAX_PASSES = 8;

const REQUEST_TYPE =
  /\b(?:express\.)?(?:Request|IncomingMessage|HttpRequest|FastifyRequest|RequestEvent|APIGatewayProxyEvent|Context|KoaRequest|HapiRequest)\b/;
const NON_REQUEST_TYPE = /\b(?:Response|ResponseInit|RequestInit|RequestOptions)\b/;
const NUMERIC_SAFE = new Set(["sql-injection", "command-injection", "path-traversal", "open-redirect"]);

interface Taint {
  tainted: boolean;
  /** True only for an explicit numeric/boolean coercion, never a type annotation. */
  numeric: boolean;
}

interface FunctionInfo {
  node: any;
  file: any;
  rel: string;
  params: any[];
  parent: FunctionInfo | null;
}

interface Finding {
  category: string;
  severity: SinkRule["severity"];
  file: string;
  line: number;
  sink: string;
  detail: string;
  fix: string;
}

export interface TypeAwareResult {
  issues: ScanIssue[];
  note?: string;
}

let cachedTs: typeof import("typescript") | null | undefined;

async function loadTypeScript(): Promise<typeof import("typescript") | null> {
  if (cachedTs !== undefined) return cachedTs;
  try {
    const mod: any = await import("typescript");
    cachedTs = (mod.default ?? mod) as typeof import("typescript");
  } catch {
    cachedTs = null;
  }
  return cachedTs;
}

function numericBuiltin(name: string): boolean {
  return name === "Number" || name === "parseInt" || name === "parseFloat" ||
    name === "Math.floor" || name === "Math.ceil" || name === "Math.round" || name === "Math.trunc";
}

export async function analyzeTypeAwareTaint(repo: string): Promise<TypeAwareResult> {
  const ts = await loadTypeScript();
  if (!ts) return { issues: [], note: "type-aware taint skipped: the typescript package is not available" };

  const candidates: string[] = [];
  for (const file of walkFiles(repo, CODE_EXTS)) {
    if (/\.d\.[cm]?tsx?$/.test(file)) continue;
    try {
      const st = fs.statSync(file);
      if (st.isFile() && st.size <= MAX_BYTES) candidates.push(file);
    } catch {
      /* ignore unreadable files */
    }
    if (candidates.length >= MAX_FILES) break;
  }
  if (candidates.length === 0) return { issues: [] };

  let options: import("typescript").CompilerOptions = {};
  try {
    const configPath = ts.findConfigFile(repo, ts.sys.fileExists, "tsconfig.json");
    if (configPath) {
      const config = ts.readConfigFile(configPath, ts.sys.readFile);
      if (!config.error) {
        options = ts.parseJsonConfigFileContent(config.config, ts.sys, path.dirname(configPath)).options;
      }
    }
  } catch {
    /* keep the conservative defaults below */
  }
  options = {
    ...options,
    noEmit: true,
    skipLibCheck: true,
    declaration: false,
    declarationMap: false,
    sourceMap: false,
    composite: false,
    incremental: false,
    allowJs: true,
    checkJs: false,
    jsx: options.jsx ?? ts.JsxEmit.Preserve,
    module: options.module ?? ts.ModuleKind.NodeNext,
    moduleResolution: options.moduleResolution ?? ts.ModuleResolutionKind.NodeNext,
    target: options.target ?? ts.ScriptTarget.ES2022,
    esModuleInterop: true,
    resolveJsonModule: true,
    allowImportingTsExtensions: true,
  };

  let program: import("typescript").Program;
  try {
    program = ts.createProgram({ rootNames: candidates, options });
  } catch (error) {
    return { issues: [], note: "type-aware taint skipped: TypeScript program creation failed (" + String(error) + ")" };
  }
  const checker = program.getTypeChecker();

  const keyOf = (file: string): string => path.resolve(file).replace(/\\/g, "/").toLowerCase();
  const sources = new Map<string, any>();
  for (const candidate of candidates) {
    const sf = program.getSourceFile(candidate) ?? program.getSourceFile(path.resolve(candidate));
    if (sf) sources.set(keyOf(sf.fileName), sf);
  }
  if (sources.size === 0) return { issues: [] };

  const symbolAt = (node: any): any | undefined => {
    try {
      return node ? checker.getSymbolAtLocation(node) : undefined;
    } catch {
      return undefined;
    }
  };
  const resolveAlias = (symbol: any): any => {
    let current = symbol;
    for (let i = 0; current && (current.flags & ts.SymbolFlags.Alias) && i < 8; i++) {
      try {
        current = checker.getAliasedSymbol(current);
      } catch {
        break;
      }
    }
    return current;
  };
  const calleeText = (expr: any): string => {
    if (!expr) return "";
    if (ts.isIdentifier(expr)) return String(expr.text ?? "");
    if (ts.isPropertyAccessExpression(expr)) {
      const base = calleeText(expr.expression);
      return base ? base + "." + String(expr.name?.text ?? "") : String(expr.name?.text ?? "");
    }
    if (ts.isElementAccessExpression(expr)) {
      const base = calleeText(expr.expression);
      const arg = expr.argumentExpression;
      if (arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) {
        return base ? base + "." + String(arg.text ?? "") : String(arg.text ?? "");
      }
      return base;
    }
    return "";
  };
  const isFunctionNode = (node: any): boolean => Boolean(node && node.body && ts.isFunctionLike(node));

  const functions: FunctionInfo[] = [];
  const byNode = new Map<any, FunctionInfo>();
  const bySymbol = new Map<any, FunctionInfo>();
  const functionSymbol = (node: any): any | undefined => {
    if (node.name) return symbolAt(node.name);
    const parent = node.parent;
    if (!parent) return undefined;
    if (ts.isVariableDeclaration(parent) || ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent)) {
      return symbolAt(parent.name);
    }
    return undefined;
  };
  const collect = (node: any, file: any, parent: FunctionInfo | null): void => {
    if (isFunctionNode(node)) {
      const info: FunctionInfo = {
        node,
        file,
        rel: path.relative(repo, file.fileName).replace(/\\/g, "/"),
        params: node.parameters ?? [],
        parent,
      };
      functions.push(info);
      byNode.set(node, info);
      const sym = functionSymbol(node);
      if (sym) bySymbol.set(resolveAlias(sym), info);
      ts.forEachChild(node, (child: any) => collect(child, file, info));
      return;
    }
    ts.forEachChild(node, (child: any) => collect(child, file, parent));
  };
  for (const sf of sources.values()) collect(sf, sf, null);

  const taintedParams = new Map<FunctionInfo, Set<number>>();
  const addParamTaint = (fn: FunctionInfo, index: number): void => {
    if (index < 0 || index >= fn.params.length) return;
    const set = taintedParams.get(fn) ?? new Set<number>();
    set.add(index);
    taintedParams.set(fn, set);
  };
  const typeText = (node: any): string => {
    try {
      return checker.typeToString(checker.getTypeAtLocation(node));
    } catch {
      return "";
    }
  };
  const isRequestType = (text: string): boolean => REQUEST_TYPE.test(text) && !NON_REQUEST_TYPE.test(text);

  // Seed source parameters by declared type, not by variable name. This is
  // what lets a handler rename `req` to `httpReq` and still be analyzed.
  for (const fn of functions) {
    fn.params.forEach((param: any, index: number) => {
      if (isRequestType(typeText(param))) addParamTaint(fn, index);
    });
  }

  // Untyped route handlers still have a known position: the first parameter
  // (second for Express error middleware with four parameters).
  const routeRe = /^(?:app|router|server|fastify|api|routes?|route)\.(?:get|post|put|patch|delete|all|use|options|head)$/;
  const markHandler = (expr: any, use: boolean): void => {
    let target: FunctionInfo | null = null;
    if (isFunctionNode(expr)) target = byNode.get(expr) ?? null;
    else {
      const sym = symbolAt(expr);
      if (sym) target = bySymbol.get(resolveAlias(sym)) ?? null;
    }
    if (!target) return;
    addParamTaint(target, use && target.params.length >= 4 ? 1 : 0);
  };
  const seedRoutes = (node: any): void => {
    if (ts.isCallExpression(node)) {
      const name = calleeText(node.expression);
      if (routeRe.test(name)) {
        const args = node.arguments ?? [];
        const first = args[0];
        if (first && (ts.isStringLiteral(first) || ts.isNoSubstitutionTemplateLiteral(first))) {
          for (const arg of args.slice(1)) markHandler(arg, name.endsWith(".use"));
        } else if (name.endsWith(".use") && first) {
          markHandler(first, true);
        }
      }
    }
    ts.forEachChild(node, seedRoutes);
  };
  for (const sf of sources.values()) seedRoutes(sf);

  const addBindingSymbols = (pattern: any, out: Set<any>): void => {
    if (!pattern) return;
    if (ts.isIdentifier(pattern)) {
      const sym = symbolAt(pattern);
      if (sym) out.add(resolveAlias(sym));
      return;
    }
    if (ts.isObjectBindingPattern(pattern) || ts.isArrayBindingPattern(pattern)) {
      for (const element of pattern.elements ?? []) {
        if (ts.isBindingElement(element)) addBindingSymbols(element.name, out);
      }
      return;
    }
    if (ts.isBindingElement(pattern)) addBindingSymbols(pattern.name, out);
  };

  const localTaint = new Map<FunctionInfo, Set<any>>();
  const localNumeric = new Map<FunctionInfo, Set<any>>();
  const returnTaint = new Set<FunctionInfo>();
  const hits = new Map<string, Finding>();
  const ancestors = (fn: FunctionInfo): FunctionInfo[] => {
    const out: FunctionInfo[] = [];
    let current = fn.parent;
    while (current) {
      out.push(current);
      current = current.parent;
    }
    return out.reverse();
  };

  const analyzeFunction = (fn: FunctionInfo, locals: Set<any>, numericLocals: Set<any>): boolean => {
    let returns = false;
    const clean: Taint = { tainted: false, numeric: false };
    const taintedValue = (numeric: boolean): Taint => ({ tainted: true, numeric });
    const bind = (pattern: any, value: Taint): void => {
      if (!value.tainted) return;
      addBindingSymbols(pattern, locals);
      if (value.numeric) addBindingSymbols(pattern, numericLocals);
    };

    const resolveCall = (callee: any): FunctionInfo | null => {
      if (isFunctionNode(callee)) return byNode.get(callee) ?? null;
      let sym: any;
      if (ts.isPropertyAccessExpression(callee)) sym = symbolAt(callee.name);
      else if (ts.isIdentifier(callee)) sym = symbolAt(callee);
      if (sym) {
        const resolved = resolveAlias(sym);
        const direct = bySymbol.get(resolved) ?? bySymbol.get(sym);
        if (direct) return direct;
        const decl = resolved.valueDeclaration ?? resolved.declarations?.[0];
        if (decl) {
          if (byNode.has(decl)) return byNode.get(decl) ?? null;
          if (ts.isVariableDeclaration(decl) && decl.initializer && byNode.has(decl.initializer)) {
            return byNode.get(decl.initializer) ?? null;
          }
        }
      }
      return null;
    };

    const addHit = (rule: SinkRule, call: any): void => {
      const line = fn.file.getLineAndCharacterOfPosition(call.getStart(fn.file)).line + 1;
      const key = rule.category + "|" + fn.rel + "|" + line;
      if (hits.has(key)) return;
      hits.set(key, {
        category: rule.category,
        severity: rule.severity,
        file: fn.rel,
        line,
        sink: calleeText(call.expression),
        detail: rule.what,
        fix: rule.fix,
      });
    };

    const evaluation = (expr: any): Taint => {
      if (!expr) return clean;
      if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr) || ts.isNumericLiteral(expr) ||
          expr.kind === ts.SyntaxKind.TrueKeyword || expr.kind === ts.SyntaxKind.FalseKeyword ||
          expr.kind === ts.SyntaxKind.NullKeyword) {
        return clean;
      }
      if (ts.isIdentifier(expr)) {
        const sym = symbolAt(expr);
        if (sym) {
          const resolved = resolveAlias(sym);
          if (locals.has(resolved)) return taintedValue(numericLocals.has(resolved));
        }
        return clean;
      }
      if (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr)) {
        const base = evaluation(expr.expression);
        return base.tainted ? taintedValue(base.numeric) : clean;
      }
      if (ts.isTemplateExpression(expr)) {
        let tainted = false;
        let numeric = true;
        for (const span of expr.templateSpans ?? []) {
          const value = evaluation(span.expression);
          if (value.tainted) {
            tainted = true;
            numeric = numeric && value.numeric;
          }
        }
        return tainted ? taintedValue(numeric) : clean;
      }
      if (ts.isTaggedTemplateExpression(expr)) {
        const value = evaluation(expr.template);
        return value.tainted ? taintedValue(value.numeric) : clean;
      }
      if (ts.isBinaryExpression(expr)) {
        const operator = expr.operatorToken.kind;
        const assignment = operator >= ts.SyntaxKind.FirstAssignment && operator <= ts.SyntaxKind.LastAssignment;
        if (assignment) {
          const right = evaluation(expr.right);
          let value = right;
          if (operator !== ts.SyntaxKind.EqualsToken) {
            const left = evaluation(expr.left);
            value = taintedValue((!left.tainted || left.numeric) && (!right.tainted || right.numeric));
          }
          bind(expr.left, value);
          return value;
        }
        const left = evaluation(expr.left);
        const right = evaluation(expr.right);
        if (!left.tainted && !right.tainted) return clean;
        const isPlus = operator === ts.SyntaxKind.PlusToken;
        const isArithmetic = operator === ts.SyntaxKind.MinusToken || operator === ts.SyntaxKind.AsteriskToken ||
          operator === ts.SyntaxKind.AsteriskAsteriskToken || operator === ts.SyntaxKind.SlashToken ||
          operator === ts.SyntaxKind.PercentToken || operator === ts.SyntaxKind.LessThanLessThanToken ||
          operator === ts.SyntaxKind.GreaterThanGreaterThanToken || operator === ts.SyntaxKind.GreaterThanGreaterThanGreaterThanToken ||
          operator === ts.SyntaxKind.AmpersandToken || operator === ts.SyntaxKind.BarToken || operator === ts.SyntaxKind.CaretToken;
        const isComparison = operator === ts.SyntaxKind.LessThanToken || operator === ts.SyntaxKind.GreaterThanToken ||
          operator === ts.SyntaxKind.LessThanEqualsToken || operator === ts.SyntaxKind.GreaterThanEqualsToken ||
          operator === ts.SyntaxKind.EqualsEqualsToken || operator === ts.SyntaxKind.ExclamationEqualsToken ||
          operator === ts.SyntaxKind.EqualsEqualsEqualsToken || operator === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
          operator === ts.SyntaxKind.InstanceOfKeyword || operator === ts.SyntaxKind.InKeyword;
        if (isArithmetic || isComparison) return taintedValue(true);
        const numeric = (!left.tainted || left.numeric) && (!right.tainted || right.numeric);
        if (isPlus || operator === ts.SyntaxKind.AmpersandAmpersandToken ||
            operator === ts.SyntaxKind.BarBarToken || operator === ts.SyntaxKind.QuestionQuestionToken) {
          return taintedValue(numeric);
        }
        return taintedValue(false);
      }
      if (ts.isPrefixUnaryExpression(expr) || ts.isPostfixUnaryExpression(expr)) {
        const value = evaluation(expr.operand);
        if (!value.tainted) return clean;
        return taintedValue(true);
      }
      if (ts.isConditionalExpression(expr)) {
        const yes = evaluation(expr.whenTrue);
        const no = evaluation(expr.whenFalse);
        if (!yes.tainted && !no.tainted) return clean;
        return taintedValue((!yes.tainted || yes.numeric) && (!no.tainted || no.numeric));
      }
      if (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isNonNullExpression(expr) ||
          ts.isTypeAssertionExpression(expr) || ts.isAwaitExpression(expr) || ts.isSpreadElement(expr) ||
          (typeof ts.isSatisfiesExpression === "function" && ts.isSatisfiesExpression(expr))) {
        return evaluation(expr.expression);
      }
      if (ts.isNewExpression(expr)) {
        const args = (expr.arguments ?? []).map((arg: any) => evaluation(arg));
        return args.some((value: Taint) => value.tainted) ? taintedValue(false) : clean;
      }
      if (ts.isCallExpression(expr)) {
        const name = calleeText(expr.expression);
        const target = resolveCall(expr.expression);
        const argTaints = (expr.arguments ?? []).map((arg: any) => evaluation(arg));
        if (target) {
          const set = taintedParams.get(target) ?? new Set<number>();
          argTaints.forEach((value: Taint, index: number) => {
            if (value.tainted) set.add(index);
          });
          taintedParams.set(target, set);
        }
        const rule = sinkRuleFor(name);
        if (rule) {
          const argument = (expr.arguments ?? [])[rule.arg];
          const value = argument ? evaluation(argument) : clean;
          if (value.tainted && !(value.numeric && NUMERIC_SAFE.has(rule.category))) addHit(rule, expr);
        }
        if (name === "String" || name === "JSON.stringify" || name === "decodeURIComponent" || name === "decodeURI") {
          return argTaints.some((value: Taint) => value.tainted) ? taintedValue(false) : clean;
        }
        if (numericBuiltin(name)) {
          return argTaints.some((value: Taint) => value.tainted) ? taintedValue(true) : clean;
        }
        if (target && returnTaint.has(target)) return taintedValue(false);
        if (ts.isPropertyAccessExpression(expr.expression)) {
          const receiver = evaluation(expr.expression.expression);
          if (receiver.tainted) return taintedValue(receiver.numeric);
        }
        return clean;
      }
      if (ts.isObjectLiteralExpression(expr)) {
        let tainted = false;
        for (const prop of expr.properties ?? []) {
          if (ts.isPropertyAssignment(prop) && evaluation(prop.initializer).tainted) tainted = true;
          else if (ts.isSpreadAssignment(prop) && evaluation(prop.expression).tainted) tainted = true;
        }
        return tainted ? taintedValue(false) : clean;
      }
      if (ts.isArrayLiteralExpression(expr)) {
        return (expr.elements ?? []).some((element: any) => evaluation(element).tainted) ? taintedValue(false) : clean;
      }
      return clean;
    };

    const visit = (node: any): void => {
      if (!node) return;
      if (isFunctionNode(node) && node !== fn.node) return;
      if (ts.isVariableDeclaration(node)) {
        const value = node.initializer ? evaluation(node.initializer) : clean;
        bind(node.name, value);
        return;
      }
      if (ts.isReturnStatement(node)) {
        if (node.expression && evaluation(node.expression).tainted) returns = true;
        return;
      }
      if (ts.isForOfStatement(node) || ts.isForInStatement(node)) {
        const value = evaluation(node.expression);
        const initializer = node.initializer;
        if (ts.isVariableDeclarationList(initializer)) {
          for (const decl of initializer.declarations ?? []) bind(decl.name, value);
        } else {
          bind(initializer, value);
        }
        visit(node.statement);
        return;
      }
      if (ts.isExpression(node)) {
        evaluation(node);
        return;
      }
      ts.forEachChild(node, visit);
    };

    visit(fn.node.body);
    return returns;
  };

  for (let pass = 0; pass < MAX_PASSES; pass++) {
    const before =
      [...localTaint.values()].reduce((count, set) => count + set.size, 0) +
      [...localNumeric.values()].reduce((count, set) => count + set.size, 0) +
      [...taintedParams.values()].reduce((count, set) => count + set.size, 0) +
      returnTaint.size;
    for (const fn of functions) {
      const locals = new Set<any>(localTaint.get(fn) ?? []);
      const numericLocals = new Set<any>(localNumeric.get(fn) ?? []);
      for (const ancestor of ancestors(fn)) {
        for (const symbol of localTaint.get(ancestor) ?? []) locals.add(symbol);
        for (const symbol of localNumeric.get(ancestor) ?? []) numericLocals.add(symbol);
      }
      for (const index of taintedParams.get(fn) ?? []) {
        const param = fn.params[index];
        if (param) addBindingSymbols(param.name, locals);
      }
      if (analyzeFunction(fn, locals, numericLocals)) returnTaint.add(fn);
      localTaint.set(fn, locals);
      localNumeric.set(fn, numericLocals);
    }
    const after =
      [...localTaint.values()].reduce((count, set) => count + set.size, 0) +
      [...localNumeric.values()].reduce((count, set) => count + set.size, 0) +
      [...taintedParams.values()].reduce((count, set) => count + set.size, 0) +
      returnTaint.size;
    if (after === before) break;
  }

  return {
    issues: [...hits.values()]
      .sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.category.localeCompare(b.category))
      .map((hit) => ({
        type: "code",
        category: hit.category,
        severity: hit.severity,
        file: hit.file,
        line: hit.line,
        description:
          "[indicated] type-aware taint: a request-typed value reaches the " + hit.detail + " at " + hit.sink +
          " through a TypeScript-checker-resolved assignment/argument path. Confirm the route and runtime validation before treating it as exploitable.",
        fix: hit.fix,
        sourceTool: "typescript-checker",
        confidence: "indicated",
        references: [],
      })),
  };
}
