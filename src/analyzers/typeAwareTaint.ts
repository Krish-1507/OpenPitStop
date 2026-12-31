import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import type { CompilerOptions, Program, TypeChecker } from "typescript";
import { walkFiles } from "./util.js";
import { filterSourceFiles } from "./precision.js";
import {
  FRAMEWORK_REQUEST_TYPE_RE,
  isSanitizerCallee,
  NON_REQUEST_TYPE_RE,
} from "./frameworkModels.js";
import { moduleBasename } from "./securityPatterns.js";
import { sinkRuleFor, type SinkRule } from "./securitySinks.js";
import type { ScanIssue } from "./types.js";

/**
 * typeAwareTaint.ts - a bounded taint pass driven by the TypeScript checker.
 *
 * The Babel pass resolves names and relative imports heuristically. This pass
 * asks the TypeScript compiler for the symbol and declared type behind every
 * parameter, call and import, so a request argument renamed to `httpReq` still
 * counts as a source and a helper imported through a re-export still resolves.
 * Sources are seeded only by declared request type or by a known route-handler
 * position; the identifier itself is never treated as proof of request input.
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

const NUMERIC_SAFE = new Set(["sql-injection", "command-injection", "path-traversal", "open-redirect"]);
const ROUTE_CALL_RE =
  /^(?:app|router|server|fastify|api|routes?|route)\.(?:get|post|put|patch|delete|all|use|options|head)$/;

interface Taint {
  tainted: boolean;
  /** True only for an explicit numeric/boolean coercion, never a type annotation. */
  numeric: boolean;
}

const CLEAN_TAINT: Taint = { tainted: false, numeric: false };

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

export interface TypeAwareCoverage {
  /** Eligible source files after path/generated/dedupe filtering. */
  discoveredFiles: number;
  /** Source files that entered the TypeScript program and were analyzed. */
  analyzedFiles: number;
  skippedLarge: number;
  skippedByFileLimit: number;
  skippedUnreadable: number;
  passes: number;
  converged: boolean;
  truncated: boolean;
}

export interface TypeAwareResult {
  issues: ScanIssue[];
  note?: string;
  coverage: TypeAwareCoverage;
}

interface CandidateDiscovery {
  discoveredFiles: number;
  skippedLarge: number;
  skippedByFileLimit: number;
  skippedUnreadable: number;
  candidates: string[];
}

interface TaintContext {
  ts: typeof import("typescript");
  checker: TypeChecker;
  repo: string;
}

interface FunctionStore {
  functions: FunctionInfo[];
  byNode: Map<any, FunctionInfo>;
  bySymbol: Map<any, FunctionInfo>;
}

interface AnalysisState {
  ctx: TaintContext;
  byNode: Map<any, FunctionInfo>;
  bySymbol: Map<any, FunctionInfo>;
  taintedParams: Map<FunctionInfo, Set<number>>;
  localTaint: Map<FunctionInfo, Set<any>>;
  localNumeric: Map<FunctionInfo, Set<any>>;
  returnTaint: Set<FunctionInfo>;
  hits: Map<string, Finding>;
}

interface FunctionScope {
  fn: FunctionInfo;
  locals: Set<any>;
  numericLocals: Set<any>;
  returns: boolean;
}

type ExpressionEvaluator = (state: AnalysisState, expr: any, scope: FunctionScope) => Taint | undefined;

function coverageOf(overrides: Partial<TypeAwareCoverage> = {}): TypeAwareCoverage {
  return {
    discoveredFiles: 0,
    analyzedFiles: 0,
    skippedLarge: 0,
    skippedByFileLimit: 0,
    skippedUnreadable: 0,
    passes: 0,
    converged: true,
    truncated: false,
    ...overrides,
  };
}

async function loadTypeScript(): Promise<typeof import("typescript") | null> {
  try {
    return createRequire(import.meta.url)("typescript") as typeof import("typescript");
  } catch {
    return null;
  }
}

function numericBuiltin(name: string): boolean {
  return name === "Number" || name === "parseInt" || name === "parseFloat" ||
    name === "Math.floor" || name === "Math.ceil" || name === "Math.round" || name === "Math.trunc";
}

function taintedValue(numeric: boolean): Taint {
  return { tainted: true, numeric };
}

function keyOf(file: string): string {
  return path.resolve(file).replace(/\\/g, "/").toLowerCase();
}

function symbolAt(ctx: TaintContext, node: any): any | undefined {
  try {
    return node ? ctx.checker.getSymbolAtLocation(node) : undefined;
  } catch {
    return undefined;
  }
}

function resolveAlias(ctx: TaintContext, symbol: any): any {
  let current = symbol;
  for (let i = 0; current && (current.flags & ctx.ts.SymbolFlags.Alias) && i < 8; i++) {
    try {
      current = ctx.checker.getAliasedSymbol(current);
    } catch {
      break;
    }
  }
  return current;
}

function requiredModule(ctx: TaintContext, expr: any): string | null {
  if (!ctx.ts.isCallExpression(expr) || !ctx.ts.isIdentifier(expr.expression) || expr.expression.text !== "require") {
    return null;
  }
  const arg = expr.arguments[0];
  if (!arg || !ctx.ts.isStringLiteralLike(arg)) return null;
  return moduleBasename(String(arg.text));
}

function textOf(value: any): string {
  return String(value ?? "");
}

function memberText(base: string, name: string): string {
  return base ? base + "." + name : "." + name;
}

function calleeText(ctx: TaintContext, expr: any): string {
  if (!expr) return "";
  if (ctx.ts.isIdentifier(expr)) return textOf(expr.text);
  if (ctx.ts.isCallExpression(expr)) return requiredModule(ctx, expr) ?? "";
  if (ctx.ts.isPropertyAccessExpression(expr)) {
    return memberText(calleeText(ctx, expr.expression), textOf(expr.name?.text));
  }
  if (ctx.ts.isElementAccessExpression(expr)) {
    const base = calleeText(ctx, expr.expression);
    const arg = expr.argumentExpression;
    if (arg && (ctx.ts.isStringLiteral(arg) || ctx.ts.isNoSubstitutionTemplateLiteral(arg))) {
      return memberText(base, textOf(arg.text));
    }
    return base;
  }
  return "";
}

function isFunctionNode(ctx: TaintContext, node: any): boolean {
  return Boolean(node && node.body && ctx.ts.isFunctionLike(node));
}

function functionSymbol(ctx: TaintContext, node: any): any | undefined {
  if (node.name) return symbolAt(ctx, node.name);
  const parent = node.parent;
  if (!parent) return undefined;
  if (ctx.ts.isVariableDeclaration(parent) || ctx.ts.isPropertyAssignment(parent) || ctx.ts.isPropertyDeclaration(parent)) {
    return symbolAt(ctx, parent.name);
  }
  return undefined;
}

function collectFunctions(
  ctx: TaintContext,
  node: any,
  file: any,
  parent: FunctionInfo | null,
  store: FunctionStore,
): void {
  if (isFunctionNode(ctx, node)) {
    const info: FunctionInfo = {
      node,
      file,
      rel: path.relative(ctx.repo, file.fileName).replace(/\\/g, "/"),
      params: node.parameters ?? [],
      parent,
    };
    store.functions.push(info);
    store.byNode.set(node, info);
    const sym = functionSymbol(ctx, node);
    if (sym) store.bySymbol.set(resolveAlias(ctx, sym), info);
    ctx.ts.forEachChild(node, (child: any) => collectFunctions(ctx, child, file, info, store));
    return;
  }
  ctx.ts.forEachChild(node, (child: any) => collectFunctions(ctx, child, file, parent, store));
}

function buildFunctionStore(ctx: TaintContext, sources: Map<string, any>): FunctionStore {
  const store: FunctionStore = { functions: [], byNode: new Map(), bySymbol: new Map() };
  for (const sf of sources.values()) collectFunctions(ctx, sf, sf, null, store);
  return store;
}

function addParamTaint(taintedParams: Map<FunctionInfo, Set<number>>, fn: FunctionInfo, index: number): void {
  if (index < 0 || index >= fn.params.length) return;
  const set = taintedParams.get(fn) ?? new Set<number>();
  set.add(index);
  taintedParams.set(fn, set);
}

function typeText(ctx: TaintContext, node: any): string {
  try {
    return ctx.checker.typeToString(ctx.checker.getTypeAtLocation(node));
  } catch {
    return "";
  }
}

function isRequestType(text: string): boolean {
  return FRAMEWORK_REQUEST_TYPE_RE.test(text) && !NON_REQUEST_TYPE_RE.test(text);
}

function seedSourceParameters(
  ctx: TaintContext,
  functions: FunctionInfo[],
  taintedParams: Map<FunctionInfo, Set<number>>,
): void {
  // Seed source parameters by declared type, not by variable name. This is
  // what lets a handler rename `req` to `httpReq` and still be analyzed.
  for (const fn of functions) {
    fn.params.forEach((param: any, index: number) => {
      if (isRequestType(typeText(ctx, param))) addParamTaint(taintedParams, fn, index);
    });
  }
}

function markHandler(
  ctx: TaintContext,
  store: FunctionStore,
  taintedParams: Map<FunctionInfo, Set<number>>,
  expr: any,
  use: boolean,
): void {
  let target: FunctionInfo | null = null;
  if (isFunctionNode(ctx, expr)) target = store.byNode.get(expr) ?? null;
  else {
    const sym = symbolAt(ctx, expr);
    if (sym) target = store.bySymbol.get(resolveAlias(ctx, sym)) ?? null;
  }
  if (!target) return;
  addParamTaint(taintedParams, target, use && target.params.length >= 4 ? 1 : 0);
}

function isRoutePathLiteral(ctx: TaintContext, node: any): boolean {
  return ctx.ts.isStringLiteral(node) || ctx.ts.isNoSubstitutionTemplateLiteral(node);
}

function seedRouteCall(
  ctx: TaintContext,
  node: any,
  store: FunctionStore,
  taintedParams: Map<FunctionInfo, Set<number>>,
): void {
  const name = calleeText(ctx, node.expression);
  if (!ROUTE_CALL_RE.test(name)) return;
  const args = node.arguments ?? [];
  const first = args[0];
  if (first && isRoutePathLiteral(ctx, first)) {
    for (const arg of args.slice(1)) markHandler(ctx, store, taintedParams, arg, name.endsWith(".use"));
    return;
  }
  if (name.endsWith(".use") && first) markHandler(ctx, store, taintedParams, first, true);
}

function seedRouteNode(
  ctx: TaintContext,
  node: any,
  store: FunctionStore,
  taintedParams: Map<FunctionInfo, Set<number>>,
): void {
  if (ctx.ts.isCallExpression(node)) seedRouteCall(ctx, node, store, taintedParams);
  ctx.ts.forEachChild(node, (child: any) => seedRouteNode(ctx, child, store, taintedParams));
}

function seedRouteHandlers(
  ctx: TaintContext,
  sources: Map<string, any>,
  store: FunctionStore,
  taintedParams: Map<FunctionInfo, Set<number>>,
): void {
  // Untyped route handlers still have a known position: the first parameter
  // (second for Express error middleware with four parameters).
  for (const sf of sources.values()) seedRouteNode(ctx, sf, store, taintedParams);
}

function addBindingSymbols(ctx: TaintContext, pattern: any, out: Set<any>): void {
  if (!pattern) return;
  if (ctx.ts.isIdentifier(pattern)) {
    const sym = symbolAt(ctx, pattern);
    if (sym) out.add(resolveAlias(ctx, sym));
    return;
  }
  if (ctx.ts.isObjectBindingPattern(pattern) || ctx.ts.isArrayBindingPattern(pattern)) {
    for (const element of pattern.elements ?? []) {
      if (ctx.ts.isBindingElement(element)) addBindingSymbols(ctx, element.name, out);
    }
    return;
  }
  if (ctx.ts.isBindingElement(pattern)) addBindingSymbols(ctx, pattern.name, out);
}

function ancestors(fn: FunctionInfo): FunctionInfo[] {
  const out: FunctionInfo[] = [];
  let current = fn.parent;
  while (current) {
    out.push(current);
    current = current.parent;
  }
  return out.reverse();
}

function bindPattern(ctx: TaintContext, pattern: any, value: Taint, scope: FunctionScope): void {
  if (!value.tainted) return;
  addBindingSymbols(ctx, pattern, scope.locals);
  if (value.numeric) addBindingSymbols(ctx, pattern, scope.numericLocals);
}

function resolvedDeclarationInfo(state: AnalysisState, decl: any): FunctionInfo | null {
  const direct = state.byNode.get(decl);
  if (direct) return direct;
  if (!state.ctx.ts.isVariableDeclaration(decl) || !decl.initializer) return null;
  return state.byNode.get(decl.initializer) ?? null;
}

function resolveCall(state: AnalysisState, callee: any): FunctionInfo | null {
  const ts = state.ctx.ts;
  if (isFunctionNode(state.ctx, callee)) return state.byNode.get(callee) ?? null;
  let sym: any;
  if (ts.isPropertyAccessExpression(callee)) sym = symbolAt(state.ctx, callee.name);
  else if (ts.isIdentifier(callee)) sym = symbolAt(state.ctx, callee);
  if (!sym) return null;
  const resolved = resolveAlias(state.ctx, sym);
  const direct = state.bySymbol.get(resolved) ?? state.bySymbol.get(sym);
  if (direct) return direct;
  const decl = resolved.valueDeclaration ?? resolved.declarations?.[0];
  if (!decl) return null;
  return resolvedDeclarationInfo(state, decl);
}

function addHit(state: AnalysisState, scope: FunctionScope, rule: SinkRule, call: any): void {
  const line = scope.fn.file.getLineAndCharacterOfPosition(call.getStart(scope.fn.file)).line + 1;
  const key = rule.category + "|" + scope.fn.rel + "|" + line;
  if (state.hits.has(key)) return;
  state.hits.set(key, {
    category: rule.category,
    severity: rule.severity,
    file: scope.fn.rel,
    line,
    sink: calleeText(state.ctx, call.expression),
    detail: rule.what,
    fix: rule.fix,
  });
}

function evaluateLiteralsAndIdentifiers(
  state: AnalysisState,
  expr: any,
  scope: FunctionScope,
): Taint | undefined {
  const ts = state.ctx.ts;
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr) || ts.isNumericLiteral(expr) ||
      expr.kind === ts.SyntaxKind.TrueKeyword || expr.kind === ts.SyntaxKind.FalseKeyword ||
      expr.kind === ts.SyntaxKind.NullKeyword) {
    return CLEAN_TAINT;
  }
  if (!ts.isIdentifier(expr)) return undefined;
  const sym = symbolAt(state.ctx, expr);
  if (!sym) return CLEAN_TAINT;
  const resolved = resolveAlias(state.ctx, sym);
  if (scope.locals.has(resolved)) return taintedValue(scope.numericLocals.has(resolved));
  return CLEAN_TAINT;
}

function evaluateAccessAndTemplates(
  state: AnalysisState,
  expr: any,
  scope: FunctionScope,
): Taint | undefined {
  const ts = state.ctx.ts;
  if (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr)) {
    const base = evaluateExpression(state, expr.expression, scope);
    return base.tainted ? taintedValue(base.numeric) : CLEAN_TAINT;
  }
  if (ts.isTemplateExpression(expr)) {
    let tainted = false;
    let numeric = true;
    for (const span of expr.templateSpans ?? []) {
      const value = evaluateExpression(state, span.expression, scope);
      if (value.tainted) {
        tainted = true;
        numeric = numeric && value.numeric;
      }
    }
    return tainted ? taintedValue(numeric) : CLEAN_TAINT;
  }
  if (ts.isTaggedTemplateExpression(expr)) {
    const value = evaluateExpression(state, expr.template, scope);
    return value.tainted ? taintedValue(value.numeric) : CLEAN_TAINT;
  }
  return undefined;
}

function isArithmeticOperator(ts: typeof import("typescript"), operator: number): boolean {
  return operator === ts.SyntaxKind.MinusToken || operator === ts.SyntaxKind.AsteriskToken ||
    operator === ts.SyntaxKind.AsteriskAsteriskToken || operator === ts.SyntaxKind.SlashToken ||
    operator === ts.SyntaxKind.PercentToken || operator === ts.SyntaxKind.LessThanLessThanToken ||
    operator === ts.SyntaxKind.GreaterThanGreaterThanToken || operator === ts.SyntaxKind.GreaterThanGreaterThanGreaterThanToken ||
    operator === ts.SyntaxKind.AmpersandToken || operator === ts.SyntaxKind.BarToken || operator === ts.SyntaxKind.CaretToken;
}

function isComparisonOperator(ts: typeof import("typescript"), operator: number): boolean {
  return operator === ts.SyntaxKind.LessThanToken || operator === ts.SyntaxKind.GreaterThanToken ||
    operator === ts.SyntaxKind.LessThanEqualsToken || operator === ts.SyntaxKind.GreaterThanEqualsToken ||
    operator === ts.SyntaxKind.EqualsEqualsToken || operator === ts.SyntaxKind.ExclamationEqualsToken ||
    operator === ts.SyntaxKind.EqualsEqualsEqualsToken || operator === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
    operator === ts.SyntaxKind.InstanceOfKeyword || operator === ts.SyntaxKind.InKeyword;
}

function evaluateAssignment(state: AnalysisState, expr: any, operator: number, scope: FunctionScope): Taint {
  const right = evaluateExpression(state, expr.right, scope);
  let value = right;
  if (operator !== state.ctx.ts.SyntaxKind.EqualsToken) {
    const left = evaluateExpression(state, expr.left, scope);
    value = taintedValue((!left.tainted || left.numeric) && (!right.tainted || right.numeric));
  }
  bindPattern(state.ctx, expr.left, value, scope);
  return value;
}

function evaluateBinaryOperator(state: AnalysisState, expr: any, operator: number, scope: FunctionScope): Taint {
  const ts = state.ctx.ts;
  const left = evaluateExpression(state, expr.left, scope);
  const right = evaluateExpression(state, expr.right, scope);
  if (!left.tainted && !right.tainted) return CLEAN_TAINT;
  if (isArithmeticOperator(ts, operator) || isComparisonOperator(ts, operator)) return taintedValue(true);
  const numeric = (!left.tainted || left.numeric) && (!right.tainted || right.numeric);
  if (operator === ts.SyntaxKind.PlusToken || operator === ts.SyntaxKind.AmpersandAmpersandToken ||
      operator === ts.SyntaxKind.BarBarToken || operator === ts.SyntaxKind.QuestionQuestionToken) {
    return taintedValue(numeric);
  }
  return taintedValue(false);
}

function evaluateBinary(state: AnalysisState, expr: any, scope: FunctionScope): Taint | undefined {
  const ts = state.ctx.ts;
  if (!ts.isBinaryExpression(expr)) return undefined;
  const operator = expr.operatorToken.kind;
  const assignment = operator >= ts.SyntaxKind.FirstAssignment && operator <= ts.SyntaxKind.LastAssignment;
  if (assignment) return evaluateAssignment(state, expr, operator, scope);
  return evaluateBinaryOperator(state, expr, operator, scope);
}

function evaluateUnaryAndConditional(
  state: AnalysisState,
  expr: any,
  scope: FunctionScope,
): Taint | undefined {
  const ts = state.ctx.ts;
  if (ts.isPrefixUnaryExpression(expr) || ts.isPostfixUnaryExpression(expr)) {
    const value = evaluateExpression(state, expr.operand, scope);
    if (!value.tainted) return CLEAN_TAINT;
    return taintedValue(true);
  }
  if (!ts.isConditionalExpression(expr)) return undefined;
  const yes = evaluateExpression(state, expr.whenTrue, scope);
  const no = evaluateExpression(state, expr.whenFalse, scope);
  if (!yes.tainted && !no.tainted) return CLEAN_TAINT;
  return taintedValue((!yes.tainted || yes.numeric) && (!no.tainted || no.numeric));
}

function evaluateWrapped(state: AnalysisState, expr: any, scope: FunctionScope): Taint | undefined {
  const ts = state.ctx.ts;
  if (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isNonNullExpression(expr) ||
      ts.isTypeAssertionExpression(expr) || ts.isAwaitExpression(expr) || ts.isSpreadElement(expr) ||
      (typeof ts.isSatisfiesExpression === "function" && ts.isSatisfiesExpression(expr))) {
    return evaluateExpression(state, expr.expression, scope);
  }
  if (!ts.isNewExpression(expr)) return undefined;
  const args = (expr.arguments ?? []).map((arg: any) => evaluateExpression(state, arg, scope));
  return args.some((value: Taint) => value.tainted) ? taintedValue(false) : CLEAN_TAINT;
}

function propagateCallParams(state: AnalysisState, target: FunctionInfo | null, argTaints: Taint[]): void {
  if (!target) return;
  const set = state.taintedParams.get(target) ?? new Set<number>();
  argTaints.forEach((value: Taint, index: number) => {
    if (value.tainted) set.add(index);
  });
  state.taintedParams.set(target, set);
}

function recordSinkFinding(
  state: AnalysisState,
  scope: FunctionScope,
  expr: any,
  name: string,
): void {
  const rule = sinkRuleFor(name);
  if (!rule) return;
  const argument = (expr.arguments ?? [])[rule.arg];
  const value = argument ? evaluateExpression(state, argument, scope) : CLEAN_TAINT;
  if (value.tainted && !(value.numeric && NUMERIC_SAFE.has(rule.category))) addHit(state, scope, rule, expr);
}

function isStringFamilyCall(name: string): boolean {
  return name === "String" || name === "JSON.stringify" || name === "decodeURIComponent" || name === "decodeURI";
}

function resolveCallValue(
  state: AnalysisState,
  expr: any,
  name: string,
  argTaints: Taint[],
  target: FunctionInfo | null,
  scope: FunctionScope,
): Taint {
  if (isStringFamilyCall(name)) {
    return argTaints.some((value: Taint) => value.tainted) ? taintedValue(false) : CLEAN_TAINT;
  }
  if (numericBuiltin(name)) {
    return argTaints.some((value: Taint) => value.tainted) ? taintedValue(true) : CLEAN_TAINT;
  }
  if (target && state.returnTaint.has(target)) return taintedValue(false);
  if (state.ctx.ts.isPropertyAccessExpression(expr.expression)) {
    const receiver = evaluateExpression(state, expr.expression.expression, scope);
    if (receiver.tainted) return taintedValue(receiver.numeric);
  }
  return CLEAN_TAINT;
}

function evaluateCall(state: AnalysisState, expr: any, scope: FunctionScope): Taint | undefined {
  if (!state.ctx.ts.isCallExpression(expr)) return undefined;
  const name = calleeText(state.ctx, expr.expression);
  const target = resolveCall(state, expr.expression);
  const argTaints = (expr.arguments ?? []).map((arg: any) => evaluateExpression(state, arg, scope));
  if (isSanitizerCallee(name)) return CLEAN_TAINT;
  propagateCallParams(state, target, argTaints);
  recordSinkFinding(state, scope, expr, name);
  return resolveCallValue(state, expr, name, argTaints, target, scope);
}

function evaluateCollections(state: AnalysisState, expr: any, scope: FunctionScope): Taint | undefined {
  const ts = state.ctx.ts;
  if (ts.isObjectLiteralExpression(expr)) {
    let tainted = false;
    for (const prop of expr.properties ?? []) {
      if (ts.isPropertyAssignment(prop) && evaluateExpression(state, prop.initializer, scope).tainted) tainted = true;
      else if (ts.isSpreadAssignment(prop) && evaluateExpression(state, prop.expression, scope).tainted) tainted = true;
    }
    return tainted ? taintedValue(false) : CLEAN_TAINT;
  }
  if (!ts.isArrayLiteralExpression(expr)) return undefined;
  return (expr.elements ?? []).some((element: any) => evaluateExpression(state, element, scope).tainted)
    ? taintedValue(false)
    : CLEAN_TAINT;
}

const EXPRESSION_EVALUATORS: ExpressionEvaluator[] = [
  evaluateLiteralsAndIdentifiers,
  evaluateAccessAndTemplates,
  evaluateBinary,
  evaluateUnaryAndConditional,
  evaluateWrapped,
  evaluateCall,
  evaluateCollections,
];

function evaluateExpression(state: AnalysisState, expr: any, scope: FunctionScope): Taint {
  if (!expr) return CLEAN_TAINT;
  for (const evaluator of EXPRESSION_EVALUATORS) {
    const value = evaluator(state, expr, scope);
    if (value) return value;
  }
  return CLEAN_TAINT;
}

function visitVariableOrReturn(state: AnalysisState, scope: FunctionScope, node: any): boolean {
  const ts = state.ctx.ts;
  if (ts.isVariableDeclaration(node)) {
    const value = node.initializer ? evaluateExpression(state, node.initializer, scope) : CLEAN_TAINT;
    bindPattern(state.ctx, node.name, value, scope);
    return true;
  }
  if (!ts.isReturnStatement(node)) return false;
  if (node.expression && evaluateExpression(state, node.expression, scope).tainted) scope.returns = true;
  return true;
}

function visitLoop(state: AnalysisState, scope: FunctionScope, node: any): boolean {
  const ts = state.ctx.ts;
  if (!(ts.isForOfStatement(node) || ts.isForInStatement(node))) return false;
  const value = evaluateExpression(state, node.expression, scope);
  const initializer = node.initializer;
  if (ts.isVariableDeclarationList(initializer)) {
    for (const decl of initializer.declarations ?? []) bindPattern(state.ctx, decl.name, value, scope);
  } else {
    bindPattern(state.ctx, initializer, value, scope);
  }
  visitNode(state, scope, node.statement);
  return true;
}

function visitNode(state: AnalysisState, scope: FunctionScope, node: any): void {
  if (!node) return;
  if (isFunctionNode(state.ctx, node) && node !== scope.fn.node) return;
  if (visitVariableOrReturn(state, scope, node)) return;
  if (visitLoop(state, scope, node)) return;
  if (state.ctx.ts.isExpression(node)) {
    evaluateExpression(state, node, scope);
    return;
  }
  state.ctx.ts.forEachChild(node, (child: any) => visitNode(state, scope, child));
}

function analyzeFunctionScope(state: AnalysisState, scope: FunctionScope): boolean {
  visitNode(state, scope, scope.fn.node.body);
  return scope.returns;
}

function createScope(state: AnalysisState, fn: FunctionInfo): FunctionScope {
  const locals = new Set<any>(state.localTaint.get(fn) ?? []);
  const numericLocals = new Set<any>(state.localNumeric.get(fn) ?? []);
  for (const ancestor of ancestors(fn)) {
    for (const symbol of state.localTaint.get(ancestor) ?? []) locals.add(symbol);
    for (const symbol of state.localNumeric.get(ancestor) ?? []) numericLocals.add(symbol);
  }
  for (const index of state.taintedParams.get(fn) ?? []) {
    const param = fn.params[index];
    if (param) addBindingSymbols(state.ctx, param.name, locals);
  }
  return { fn, locals, numericLocals, returns: false };
}

function analyzeOneFunction(state: AnalysisState, fn: FunctionInfo): void {
  const scope = createScope(state, fn);
  if (analyzeFunctionScope(state, scope)) state.returnTaint.add(fn);
  state.localTaint.set(fn, scope.locals);
  state.localNumeric.set(fn, scope.numericLocals);
}

function sumSetSizes(sets: Iterable<Set<any>>): number {
  let total = 0;
  for (const set of sets) total += set.size;
  return total;
}

function taintCount(state: AnalysisState): number {
  return (
    sumSetSizes(state.localTaint.values()) +
    sumSetSizes(state.localNumeric.values()) +
    sumSetSizes(state.taintedParams.values()) +
    state.returnTaint.size
  );
}

function runPasses(state: AnalysisState, functions: FunctionInfo[]): { passesRun: number; converged: boolean } {
  let passesRun = 0;
  let converged = false;
  for (let pass = 0; pass < MAX_PASSES; pass++) {
    passesRun++;
    const before = taintCount(state);
    for (const fn of functions) analyzeOneFunction(state, fn);
    const after = taintCount(state);
    if (after === before) {
      converged = true;
      break;
    }
  }
  return { passesRun, converged };
}

function discoverCandidates(repo: string): CandidateDiscovery {
  let discoveredFiles = 0;
  let skippedLarge = 0;
  let skippedUnreadable = 0;
  const candidates: string[] = [];
  for (const file of filterSourceFiles(repo, walkFiles(repo, CODE_EXTS))) {
    if (/\.d\.[cm]?tsx?$/.test(file)) continue;
    discoveredFiles++;
    try {
      const st = fs.statSync(file);
      if (!st.isFile()) skippedUnreadable++;
      else if (st.size > MAX_BYTES) skippedLarge++;
      else if (candidates.length < MAX_FILES) candidates.push(file);
    } catch {
      skippedUnreadable++;
    }
  }
  const skippedByFileLimit = discoveredFiles - candidates.length - skippedLarge - skippedUnreadable;
  return { discoveredFiles, skippedLarge, skippedByFileLimit, skippedUnreadable, candidates };
}

function compilerOptions(ts: typeof import("typescript"), repo: string): CompilerOptions {
  let options: CompilerOptions = {};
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
  return {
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
}

function createProgramOrFailure(
  ts: typeof import("typescript"),
  candidates: string[],
  options: CompilerOptions,
): { program?: Program; failure?: unknown } {
  try {
    return { program: ts.createProgram({ rootNames: candidates, options }) };
  } catch (error) {
    return { failure: error };
  }
}

function indexSources(program: Program, candidates: string[]): Map<string, any> {
  const sources = new Map<string, any>();
  for (const candidate of candidates) {
    const sf = program.getSourceFile(candidate) ?? program.getSourceFile(path.resolve(candidate));
    if (sf) sources.set(keyOf(sf.fileName), sf);
  }
  return sources;
}

function emptyDiscoveryResult(discovery: CandidateDiscovery): TypeAwareResult {
  const { discoveredFiles, skippedLarge, skippedByFileLimit, skippedUnreadable } = discovery;
  const coverage = coverageOf({
    discoveredFiles,
    skippedLarge,
    skippedByFileLimit,
    skippedUnreadable,
    truncated: discoveredFiles > 0,
  });
  return {
    issues: [],
    coverage,
    ...(coverage.truncated
      ? { note: "type-aware taint analyzed 0 of " + discoveredFiles + " eligible files (size/limit/unreadable bounds)" }
      : {}),
  };
}

function programFailureResult(discovery: CandidateDiscovery, failure: unknown): TypeAwareResult {
  const { discoveredFiles, skippedLarge, skippedByFileLimit, skippedUnreadable } = discovery;
  return {
    issues: [],
    coverage: coverageOf({ discoveredFiles, skippedLarge, skippedByFileLimit, skippedUnreadable, truncated: true }),
    note: "type-aware taint skipped: TypeScript program creation failed (" + String(failure) + ")",
  };
}

function noSourcesResult(discovery: CandidateDiscovery): TypeAwareResult {
  const { discoveredFiles, skippedLarge, skippedByFileLimit, skippedUnreadable } = discovery;
  return {
    issues: [],
    coverage: coverageOf({
      discoveredFiles,
      analyzedFiles: 0,
      skippedLarge,
      skippedByFileLimit,
      skippedUnreadable,
      truncated: true,
    }),
    note: "type-aware taint analyzed 0 of " + discoveredFiles + " eligible files (TypeScript exposed no source files)",
  };
}

function createAnalysisState(ctx: TaintContext, store: FunctionStore): AnalysisState {
  return {
    ctx,
    byNode: store.byNode,
    bySymbol: store.bySymbol,
    taintedParams: new Map(),
    localTaint: new Map(),
    localNumeric: new Map(),
    returnTaint: new Set(),
    hits: new Map(),
  };
}

function toScanIssue(hit: Finding): ScanIssue {
  return {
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
  };
}

function buildResult(
  state: AnalysisState,
  discovery: CandidateDiscovery,
  analyzedFiles: number,
  passesRun: number,
  converged: boolean,
): TypeAwareResult {
  const { discoveredFiles, skippedLarge, skippedByFileLimit, skippedUnreadable } = discovery;
  const coverage = coverageOf({
    discoveredFiles,
    analyzedFiles,
    skippedLarge,
    skippedByFileLimit,
    skippedUnreadable,
    passes: passesRun,
    converged,
    truncated: discoveredFiles > analyzedFiles || skippedLarge > 0 || skippedByFileLimit > 0 || skippedUnreadable > 0,
  });
  const issues = [...state.hits.values()]
    .sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.category.localeCompare(b.category))
    .map(toScanIssue);
  if (!coverage.truncated) return { issues, coverage };
  return {
    issues,
    coverage,
    note:
      `type-aware taint analyzed ${coverage.analyzedFiles} of ${discoveredFiles} eligible files ` +
      `(${skippedLarge} over ${MAX_BYTES} bytes, ${skippedByFileLimit} over the ${MAX_FILES}-file limit, ` +
      `${skippedUnreadable} unreadable); coverage is partial`,
  };
}

export async function analyzeTypeAwareTaint(repo: string): Promise<TypeAwareResult> {
  const ts = await loadTypeScript();
  if (!ts) return { issues: [], coverage: coverageOf(), note: "type-aware taint skipped: the typescript package is not available" };

  const discovery = discoverCandidates(repo);
  if (discovery.candidates.length === 0) return emptyDiscoveryResult(discovery);

  const options = compilerOptions(ts, repo);
  const created = createProgramOrFailure(ts, discovery.candidates, options);
  const program = created.program;
  if (!program) return programFailureResult(discovery, created.failure);

  const sources = indexSources(program, discovery.candidates);
  if (sources.size === 0) return noSourcesResult(discovery);

  const ctx: TaintContext = { ts, checker: program.getTypeChecker(), repo };
  const store = buildFunctionStore(ctx, sources);
  const state = createAnalysisState(ctx, store);
  seedSourceParameters(ctx, store.functions, state.taintedParams);
  seedRouteHandlers(ctx, sources, store, state.taintedParams);
  const { passesRun, converged } = runPasses(state, store.functions);
  return buildResult(state, discovery, sources.size, passesRun, converged);
}
