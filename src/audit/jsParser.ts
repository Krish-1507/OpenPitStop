import { parse } from "@babel/parser";
import type {
  JsCall,
  JsCatch,
  JsFileIndex,
  JsFunction,
  JsImport,
  JsImportBinding,
  JsLoop,
  JsRegex,
  JsRoute,
  JsTest,
} from "./indexTypes.js";

/**
 * audit/jsParser.ts — one Babel pass per JS/TS file.
 *
 * The pass records facts, not verdicts: every function's size, complexity,
 * calls and loops; every import/export; every regex and type escape. Rules in
 * rules.ts decide what (if anything) those facts mean.
 *
 * Nested functions get their own record and do not inherit the parent's call
 * or complexity counts.
 */

const MAX_TOKENS = 400;

const KEYWORDS = new Set([
  "if", "else", "for", "while", "do", "switch", "case", "default", "return", "await",
  "async", "function", "const", "let", "var", "class", "new", "try", "catch", "finally",
  "throw", "typeof", "instanceof", "in", "of", "break", "continue", "yield",
]);

const DECISION = new Set(["IfStatement", "CatchClause", "ConditionalExpression", "SwitchCase"]);

const LOOP = new Set(["ForStatement", "ForInStatement", "ForOfStatement", "WhileStatement", "DoWhileStatement"]);

const CONTROL = new Set([
  "IfStatement", "ForStatement", "ForInStatement", "ForOfStatement", "WhileStatement",
  "DoWhileStatement", "SwitchStatement", "TryStatement", "CatchClause",
]);

const FUNCTION_NODES = new Set([
  "FunctionDeclaration",
  "FunctionExpression",
  "ArrowFunctionExpression",
  "ClassMethod",
  "ObjectMethod",
  "ClassPrivateMethod",
]);

const KEY_ONLY_PARENTS = new Set(["ClassProperty", "ClassMethod", "ObjectMethod", "TSPropertySignature"]);

const ASSERT_CALLS = /^(expect|assert|should|chai|assertThat|assertEqual|assertThrows|assertRejects|deepEqual|equal|ok|throws|rejects)$/i;

export function tokenizeSnippet(source: string): string[] {
  const re = /[A-Za-z_$][\w$]*|\d+(?:\.\d+)?|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|===|!==|==|!=|<=|>=|&&|\|\||\?\?|=>|[+\-*/%<>=!?:]/g;
  const tokens: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = re.exec(source)) !== null && tokens.length < MAX_TOKENS) {
    const token = match[0];
    if (/^[A-Za-z_$]/.test(token)) tokens.push(KEYWORDS.has(token) ? token : "I");
    else if (/^\d/.test(token)) tokens.push("N");
    else if (/^['"]/.test(token)) tokens.push("S");
    else tokens.push(token);
  }
  return tokens;
}

function nameOf(node: any): string {
  if (!node) return "";
  if (node.type === "Identifier") return node.name;
  if (node.type === "StringLiteral") return String(node.value);
  if (node.type === "PrivateName") return node.id?.name ?? "";
  return "";
}

function calleeOf(node: any): { name: string; object?: string } {
  if (!node) return { name: "<unknown>" };
  if (node.type === "Identifier") return { name: node.name };
  if (node.type === "MemberExpression") {
    const property = node.property;
    const name = node.computed && property?.type === "StringLiteral" ? String(property.value) : nameOf(property);
    const object =
      node.object?.type === "Identifier"
        ? node.object.name
        : node.object?.type === "ThisExpression"
          ? "this"
          : undefined;
    return { name: name || "<computed>", ...(object ? { object } : {}) };
  }
  return { name: "<computed>" };
}

function callFunctionName(node: any, parent: any): string {
  const callee = calleeOf(parent.callee);
  const line = node.loc?.start?.line ?? 1;
  const isArgument = Boolean(parent.arguments?.includes(node));
  if (isArgument && /^(get|post|put|patch|delete|all|use|route)$/i.test(callee.name)) {
    return "<handler:" + line + ">";
  }
  if (isArgument && /^(test|it|describe)$/i.test(callee.name)) {
    return "<test:" + line + ">";
  }
  return "<callback:" + line + ">";
}

function functionNameFor(node: any, parent: any): string {
  if (node.id?.name) return node.id.name;
  if (parent?.type === "VariableDeclarator" && parent.id?.type === "Identifier") return parent.id.name;
  if (parent?.type === "ObjectProperty" || parent?.type === "ClassProperty") return nameOf(parent.key);
  if (parent?.type === "AssignmentExpression") return nameOf(parent.left);
  if (parent?.type === "ExportDefaultDeclaration") return "default";
  if (parent?.type === "CallExpression") return callFunctionName(node, parent);
  return "<anonymous:" + (node.loc?.start?.line ?? 1) + ">";
}

function functionKindOf(node: any): JsFunction["kind"] {
  if (node.type === "ClassMethod" || node.type === "ObjectMethod" || node.type === "ClassPrivateMethod") {
    return "method";
  }
  return node.type === "ArrowFunctionExpression" ? "arrow" : "function";
}

function isExportedFunction(node: any, parent: any, exportedNodes: Set<any>): boolean {
  return exportedNodes.has(node) || (parent?.type === "ExportNamedDeclaration" && parent.declaration === node);
}

function functionTokensOf(node: any, content: string): string[] {
  return node.start !== undefined && node.end !== undefined ? tokenizeSnippet(content.slice(node.start, node.end)) : [];
}

function recordAny(child: any, index: JsFileIndex, startLine: number): void {
  if (child.type !== "TSAnyKeyword") return;
  index.anyCount += 1;
  index.anyLines.push(child.loc?.start?.line ?? startLine);
}

function collectParamFacts(param: any, fn: JsFunction, index: JsFileIndex, startLine: number): void {
  walkAst(param, (child) => {
    if (child.type === "Identifier" && child.name && !fn.params.includes(child.name)) fn.params.push(child.name);
    recordAny(child, index, startLine);
  });
}

function collectReturnTypeAny(returnType: any, index: JsFileIndex, startLine: number): void {
  walkAst(returnType, (child) => recordAny(child, index, startLine));
}

function isRouteCall(callee: { name: string; object?: string }): boolean {
  return (
    /^(get|post|put|patch|delete|all|use|route)$/i.test(callee.name) &&
    typeof callee.object === "string" &&
    /^(app|router|server|api|routes?)$/i.test(callee.object)
  );
}

function callArguments(node: any, content: string): string[] {
  return (node.arguments ?? []).map((arg: any) => {
    const raw = arg?.start !== undefined && arg?.end !== undefined ? content.slice(arg.start, arg.end) : "";
    return raw.replace(/\s+/g, " ").trim().slice(0, 80);
  });
}

function collectExportDeclaration(node: any, exports: JsFileIndex["exports"]): void {
  if (!node.declaration) return;
  const line = node.loc?.start?.line ?? 1;
  const declaration = node.declaration;
  if (declaration.id?.name) {
    exports.push({ name: declaration.id.name, line, isDefault: false });
  }
  for (const declarator of declaration.declarations ?? []) {
    if (declarator.id?.type === "Identifier") {
      exports.push({ name: declarator.id.name, line, isDefault: false });
    }
  }
}

function collectNamedExportSpecifiers(
  node: any,
  exports: JsFileIndex["exports"],
  used: Set<string>,
): void {
  const line = node.loc?.start?.line ?? 1;
  for (const spec of node.specifiers ?? []) {
    const name = nameOf(spec.exported) || nameOf(spec.local);
    if (name) exports.push({ name, line, isDefault: false });
  }
  if (!node.source) {
    // `import { Foo } ...; export { Foo }` is a real use of Foo. The
    // switch returns before walking specifiers, so record it here.
    for (const spec of node.specifiers ?? []) {
      const local = nameOf(spec.local);
      if (local) used.add(local);
    }
  }
}

function pushReExportImport(node: any, line: number, imports: JsFileIndex["imports"]): void {
  const specifiers = node.specifiers ?? [];
  const namespaceOnly = specifiers.some((spec: any) => spec.type === "ExportNamespaceSpecifier");
  const bindings: JsImportBinding[] = namespaceOnly
    ? []
    : specifiers.map((spec: any) => ({
        local: nameOf(spec.local) || nameOf(spec.exported),
        imported: nameOf(spec.local) || nameOf(spec.exported),
        typeOnly: node.exportKind === "type" || spec.exportKind === "type",
      }));
  imports.push({
    specifier: String(node.source.value ?? ""),
    line,
    start: node.start ?? 0,
    end: node.end ?? 0,
    bindings,
    sideEffect: false,
    reExport: namespaceOnly ? "star" : "named",
  });
}

function walkAst(node: any, visit: (node: any) => void): void {
  if (!node || typeof node !== "object") return;
  visit(node);
  for (const key of Object.keys(node)) {
    if (key === "loc" || key === "start" || key === "end" || key === "extra") continue;
    const value = node[key];
    if (Array.isArray(value)) for (const child of value) walkAst(child, visit);
    else if (value && typeof value === "object" && typeof value.type === "string") walkAst(value, visit);
  }
}

function isImportBinding(parent: any): boolean {
  return Boolean(
    parent &&
      (parent.type === "ImportSpecifier" ||
        parent.type === "ImportDefaultSpecifier" ||
        parent.type === "ImportNamespaceSpecifier"),
  );
}

function isDeclarationName(node: any, parent: any): boolean {
  if (!parent) return false;
  if (parent.type === "VariableDeclarator" && parent.id === node) return true;
  if (parent.type === "CatchClause" && parent.param === node) return true;
  if (parent.type === "ClassDeclaration" && parent.id === node) return true;
  return false;
}

function isPropertyKey(node: any, parent: any): boolean {
  if (!parent || parent.computed) return false;
  if (parent.type === "MemberExpression") return parent.property === node;
  if (parent.type === "ObjectProperty") return parent.key === node && !parent.shorthand;
  return KEY_ONLY_PARENTS.has(parent.type) && parent.key === node;
}

function isLabel(parent: any): boolean {
  if (!parent) return false;
  return parent.type === "LabeledStatement" || parent.type === "BreakStatement" || parent.type === "ContinueStatement";
}

interface WalkContext {
  fn: JsFunction | null;
  depth: number;
  loops: JsLoop[];
}

function exportedNodesOf(program: any): Set<any> {
  const exported = new Set<any>();
  for (const statement of program.body ?? []) {
    if (statement.type === "ExportNamedDeclaration" && statement.declaration) exported.add(statement.declaration);
    if (statement.type === "ExportDefaultDeclaration" && statement.declaration) exported.add(statement.declaration);
  }
  return exported;
}

/**
 * Function parameters and return types are walked separately, which used to
 * skip the type identifiers inside them. A type-only import then looked unused
 * even though it was referenced. This also covers interfaces, generics and
 * `implements` clauses.
 */
function collectTypeReferences(program: any, used: Set<string>): void {
  const noteTypeName = (node: any): void => {
    if (!node) return;
    if (node.type === "Identifier") used.add(node.name);
    else if (node.type === "TSQualifiedName") noteTypeName(node.left);
    else if (node.type === "TSInstantiationExpression") noteTypeName(node.expression);
  };
  walkAst(program, (node) => {
    if (node.type === "TSTypeReference") noteTypeName(node.typeName);
    else if (node.type === "TSTypeQuery") noteTypeName(node.exprName);
    else if (node.type === "TSExpressionWithTypeArguments") noteTypeName(node.expression);
  });
}

class JsIndexWalker {
  private used: Set<string>;
  private exportedNodes: Set<any>;

  constructor(
    private index: JsFileIndex,
    private content: string,
    exportedNodes: Set<any>,
    used: Set<string>,
  ) {
    this.exportedNodes = exportedNodes;
    this.used = used;
  }

  private assertionIn(node: any): boolean {
    let found = false;
    walkAst(node, (child) => {
      if (found || child.type !== "CallExpression") return;
      const callee = calleeOf(child.callee);
      if (ASSERT_CALLS.test(callee.name) || (callee.object !== undefined && ASSERT_CALLS.test(callee.object))) found = true;
    });
    return found;
  }

  private testCallInfo(
    callee: { name: string; object?: string },
    bareIdentifier: boolean,
  ): { name: string; skipped: boolean } | null {
    // A bare test()/it()/describe() is a test declaration. `value.test(...)`
    // and `/regex/.test(...)` are calls on an object and must never be counted
    // as tests, even though the method name is "test".
    if (bareIdentifier && /^(test|it|describe)$/i.test(callee.name)) {
      return { name: callee.name, skipped: false };
    }
    if (
      (callee.name === "skip" || callee.name === "todo") &&
      callee.object !== undefined &&
      /^(test|it|describe)$/i.test(callee.object)
    ) {
      return { name: callee.object, skipped: true };
    }
    return null;
  }

  private walkChildren(node: any, ctx: WalkContext): void {
    for (const key of Object.keys(node)) {
      if (key === "loc" || key === "start" || key === "end" || key === "extra") continue;
      const value = node[key];
      if (Array.isArray(value)) {
        for (const child of value) {
          if (child && typeof child === "object" && typeof child.type === "string") this.walk(child, node, ctx);
        }
      } else if (value && typeof value === "object" && typeof value.type === "string") {
        this.walk(value, node, ctx);
      }
    }
  }

  private enterFunction(node: any, parent: any, parentCtx: WalkContext): void {
    const name = functionNameFor(node, parent);
    const body = node.body;
    const startLine = node.loc?.start?.line ?? 1;
    const endLine = node.loc?.end?.line ?? startLine;
    const fn: JsFunction = {
      name,
      kind: functionKindOf(node),
      line: startLine,
      endLine,
      loc: Math.max(1, endLine - startLine + 1),
      params: [],
      async: Boolean(node.async),
      exported: isExportedFunction(node, parent, this.exportedNodes),
      cyclomatic: 1,
      maxDepth: 0,
      awaits: 0,
      calls: [],
      loops: [],
      tokens: functionTokensOf(node, this.content),
      ...(parentCtx.fn ? { parent: parentCtx.fn.name } : {}),
    };
    for (const param of node.params ?? []) collectParamFacts(param, fn, this.index, startLine);
    if (node.returnType) collectReturnTypeAny(node.returnType, this.index, startLine);
    this.index.functions.push(fn);
    if (body && typeof body === "object") {
      this.walk(body, node, { fn, depth: 0, loops: [] });
    }
  }

  private importDeclaration(node: any): void {
    const bindings: JsImportBinding[] = [];
    for (const spec of node.specifiers ?? []) {
      const local = spec.local?.name ?? "";
      const imported =
        spec.type === "ImportDefaultSpecifier"
          ? "default"
          : spec.type === "ImportNamespaceSpecifier"
            ? "*"
            : nameOf(spec.imported) || local;
      if (local) bindings.push({ local, imported, typeOnly: node.importKind === "type" || spec.importKind === "type" });
    }
    const entry: JsImport = {
      specifier: String(node.source?.value ?? ""),
      line: node.loc?.start?.line ?? 1,
      start: node.start ?? 0,
      end: node.end ?? 0,
      bindings,
      sideEffect: bindings.length === 0,
    };
    this.index.imports.push(entry);
  }

  private exportNamed(node: any): void {
    const line = node.loc?.start?.line ?? 1;
    collectExportDeclaration(node, this.index.exports);
    collectNamedExportSpecifiers(node, this.index.exports, this.used);
    if (node.source) pushReExportImport(node, line, this.index.imports);
  }

  private exportDefault(node: any): void {
    this.index.exports.push({ name: "default", line: node.loc?.start?.line ?? 1, isDefault: true });
  }

  private exportAll(node: any): void {
    this.index.imports.push({
      specifier: String(node.source?.value ?? ""),
      line: node.loc?.start?.line ?? 1,
      start: node.start ?? 0,
      end: node.end ?? 0,
      bindings: [],
      sideEffect: false,
      reExport: "star",
    });
  }

  private recordCall(call: JsCall, ctx: WalkContext): void {
    if (!ctx.fn) {
      this.index.calls.push(call);
      return;
    }
    ctx.fn.calls.push(call);
    if (call.awaited) ctx.fn.awaits += 1;
    const loop = ctx.loops[ctx.loops.length - 1];
    if (!loop) return;
    loop.calls.push({ name: call.name, ...(call.object ? { object: call.object } : {}), line: call.line });
    if (call.awaited) loop.awaits += 1;
  }

  private recordTest(
    node: any,
    callee: { name: string; object?: string },
    line: number,
    endLine: number,
  ): void {
    const testInfo = this.testCallInfo(callee, node.callee?.type === "Identifier");
    if (!testInfo) return;
    const nameArg = node.arguments?.[0];
    const name = nameArg?.type === "StringLiteral" ? String(nameArg.value) : "<dynamic>";
    const callback = node.arguments?.[node.arguments.length - 1];
    const test: JsTest = {
      name,
      line,
      endLine,
      hasAssertion: callback ? this.assertionIn(callback) : false,
      skipped: testInfo.skipped,
    };
    this.index.tests.push(test);
  }

  private recordRoute(node: any, callee: { name: string; object?: string }, line: number): void {
    if (!isRouteCall(callee)) return;
    const pathArg = node.arguments?.[0];
    if (pathArg?.type !== "StringLiteral" || !String(pathArg.value).startsWith("/")) return;
    const handler = node.arguments?.[1];
    const handlerName = handler
      ? handler.type === "Identifier"
        ? handler.name
        : functionNameFor(handler, node)
      : undefined;
    const route: JsRoute = {
      method: callee.name.toUpperCase(),
      routePath: String(pathArg.value),
      line,
      ...(handlerName ? { handlerName } : {}),
      ...(handler ? { handlerLine: handler.loc?.start?.line ?? line } : {}),
    };
    this.index.routes.push(route);
  }

  private callExpression(node: any, parent: any, ctx: WalkContext): void {
    const callee = calleeOf(node.callee);
    const line = node.loc?.start?.line ?? 1;
    const endLine = node.loc?.end?.line ?? line;
    const awaited = parent?.type === "AwaitExpression";
    const call: JsCall = {
      name: callee.name,
      ...(callee.object ? { object: callee.object } : {}),
      line,
      endLine,
      args: callArguments(node, this.content),
      awaited,
      statement: parent?.type === "ExpressionStatement",
      inLoop: ctx.loops.length > 0,
    };
    this.recordCall(call, ctx);
    this.recordTest(node, callee, line, endLine);
    this.recordRoute(node, callee, line);
  }

  private newExpression(node: any): void {
    if (node.callee?.name === "RegExp") {
      const arg = node.arguments?.[0];
      if (arg?.type !== "StringLiteral") {
        this.index.regexes.push({
          pattern: arg?.start !== undefined ? this.content.slice(arg.start, arg.end).slice(0, 120) : "<dynamic>",
          flags: "",
          line: node.loc?.start?.line ?? 1,
          dynamic: true,
        });
      }
    }
  }

  private stringLiteral(node: any, ctx: WalkContext): void {
    this.index.strings.push({ value: String(node.value), line: node.loc?.start?.line ?? 1, inFunction: Boolean(ctx.fn) });
  }

  private templateLiteral(node: any, ctx: WalkContext): void {
    if ((node.expressions ?? []).length === 0) {
      const value = (node.quasis ?? []).map((quasi: any) => String(quasi.value?.cooked ?? "")).join("");
      if (value) this.index.strings.push({ value, line: node.loc?.start?.line ?? 1, inFunction: Boolean(ctx.fn) });
    }
  }

  private numericLiteral(node: any, ctx: WalkContext): void {
    this.index.numbers.push({ value: Number(node.value), line: node.loc?.start?.line ?? 1, inFunction: Boolean(ctx.fn) });
  }

  private anyKeyword(node: any): void {
    this.index.anyCount += 1;
    this.index.anyLines.push(node.loc?.start?.line ?? 1);
  }

  private nonNullExpression(node: any): void {
    this.index.nonNullCount += 1;
    this.index.nonNullLines.push(node.loc?.start?.line ?? 1);
  }

  private binaryExpression(node: any): void {
    if (node.operator === "==" || node.operator === "!=") {
      const nullish = (side: any) =>
        side?.type === "NullLiteral" || (side?.type === "Identifier" && side.name === "undefined");
      if (!nullish(node.left) && !nullish(node.right)) {
        this.index.looseEquality.push({ line: node.loc?.start?.line ?? 1, operator: node.operator });
      }
    }
  }

  private logicalExpression(node: any, ctx: WalkContext): void {
    if (ctx.fn && (node.operator === "&&" || node.operator === "||" || node.operator === "??")) {
      ctx.fn.cyclomatic += 1;
    }
  }

  private catchClause(node: any): void {
    const statements = node.body?.body ?? [];
    const onlyLogs =
      statements.length > 0 &&
      statements.every((statement: any) => {
        if (statement.type !== "ExpressionStatement" || statement.expression?.type !== "CallExpression") return false;
        return calleeOf(statement.expression.callee).object === "console";
      });
    const bodyText =
      typeof node.body?.start === "number" && typeof node.body?.end === "number"
        ? this.content.slice(node.body.start, node.body.end)
        : "";
    const entry: JsCatch = {
      line: node.loc?.start?.line ?? 1,
      endLine: node.loc?.end?.line ?? 1,
      empty: statements.length === 0,
      documented: /\/\/[^\n]*|\/\*[\s\S]*?\*\//.test(bodyText),
      onlyLogs,
    };
    this.index.catches.push(entry);
  }

  private regexpLiteral(node: any): void {
    const pattern = String(node.pattern ?? "");
    if (!pattern) return;
    const regex: JsRegex = {
      pattern,
      flags: String(node.flags ?? ""),
      line: node.loc?.start?.line ?? 1,
      dynamic: false,
    };
    this.index.regexes.push(regex);
  }

  private identifier(node: any, parent: any): void {
    if (isImportBinding(parent) || isDeclarationName(node, parent)) return;
    if (!isPropertyKey(node, parent) && !isLabel(parent)) this.used.add(node.name);
  }

  private traverseRemaining(node: any, ctx: WalkContext): void {
    if (LOOP.has(node.type)) {
      const loop: JsLoop = {
        kind: node.type,
        line: node.loc?.start?.line ?? 1,
        endLine: node.loc?.end?.line ?? 1,
        awaits: 0,
        calls: [],
      };
      if (ctx.fn) {
        ctx.fn.cyclomatic += 1;
        ctx.fn.loops.push(loop);
      }
      ctx.loops.push(loop);
      this.walkChildren(node, ctx);
      ctx.loops.pop();
      return;
    }

    if (DECISION.has(node.type) && ctx.fn) {
      ctx.fn.cyclomatic += 1;
      ctx.fn.maxDepth = Math.max(ctx.fn.maxDepth, ctx.depth + 1);
    }

    if (CONTROL.has(node.type) && ctx.fn) {
      const depth = ctx.depth + 1;
      ctx.fn.maxDepth = Math.max(ctx.fn.maxDepth, depth);
      const saved = ctx.depth;
      ctx.depth = depth;
      this.walkChildren(node, ctx);
      ctx.depth = saved;
      return;
    }

    this.walkChildren(node, ctx);
  }

  private handleLeafNode(node: any, parent: any, ctx: WalkContext): boolean | null {
    switch (node.type) {
      case "ImportDeclaration":
        this.importDeclaration(node);
        return true;
      case "StringLiteral":
        this.stringLiteral(node, ctx);
        return true;
      case "NumericLiteral":
        this.numericLiteral(node, ctx);
        return true;
      case "RegExpLiteral":
        this.regexpLiteral(node);
        return true;
      case "Identifier":
        this.identifier(node, parent);
        return true;
      case "JSXIdentifier":
        this.used.add(node.name);
        return true;
      default:
        return null;
    }
  }

  private handleModuleAndCall(node: any, parent: any, ctx: WalkContext): boolean | null {
    switch (node.type) {
      case "ExportNamedDeclaration":
        this.exportNamed(node);
        break;
      case "ExportDefaultDeclaration":
        this.exportDefault(node);
        break;
      case "ExportAllDeclaration":
        this.exportAll(node);
        break;
      case "CallExpression":
        this.callExpression(node, parent, ctx);
        break;
      case "NewExpression":
        this.newExpression(node);
        break;
      default:
        return null;
    }
    return false;
  }

  private handleLiteralAndControl(node: any, ctx: WalkContext): boolean | null {
    switch (node.type) {
      case "TemplateLiteral":
        this.templateLiteral(node, ctx);
        break;
      case "TSAnyKeyword":
        this.anyKeyword(node);
        break;
      case "TSNonNullExpression":
        this.nonNullExpression(node);
        break;
      case "BinaryExpression":
        this.binaryExpression(node);
        break;
      case "LogicalExpression":
        this.logicalExpression(node, ctx);
        break;
      case "CatchClause":
        this.catchClause(node);
        break;
      default:
        return null;
    }
    return false;
  }

  walk(node: any, parent: any, ctx: WalkContext): void {
    if (!node || typeof node !== "object") return;
    if (FUNCTION_NODES.has(node.type)) {
      this.enterFunction(node, parent, ctx);
      return;
    }
    const handled =
      this.handleLeafNode(node, parent, ctx) ??
      this.handleModuleAndCall(node, parent, ctx) ??
      this.handleLiteralAndControl(node, ctx);
    if (handled === true) return;
    this.traverseRemaining(node, ctx);
  }
}

export function parseJsFile(relative: string, content: string): JsFileIndex {
  const index: JsFileIndex = {
    file: relative,
    parseOk: false,
    lines: content.split(/\r?\n/).length,
    functions: [],
    imports: [],
    exports: [],
    calls: [],
    routes: [],
    tests: [],
    catches: [],
    strings: [],
    numbers: [],
    regexes: [],
    anyCount: 0,
    anyLines: [],
    nonNullCount: 0,
    nonNullLines: [],
    typeIgnoreLines: [],
    looseEquality: [],
    usedNames: [],
  };

  const used = new Set<string>();
  content.split(/\r?\n/).forEach((line, i) => {
    if (/@ts-(?:ignore|expect-error|nocheck)/.test(line)) index.typeIgnoreLines.push(i + 1);
  });

  let ast: any;
  try {
    ast = parse(content, {
      sourceType: "unambiguous",
      errorRecovery: true,
      plugins: ["typescript", "jsx", "decorators-legacy", "classProperties", "importAttributes"],
    });
  } catch (error) {
    index.error = (error as Error).message.slice(0, 240);
    return index;
  }

  collectTypeReferences(ast.program, used);
  const exportedNodes = exportedNodesOf(ast.program);
  const walker = new JsIndexWalker(index, content, exportedNodes, used);
  walker.walk(ast.program, null, { fn: null, depth: 0, loops: [] });
  index.usedNames = [...used].sort();
  index.parseOk = true;
  return index;
}
