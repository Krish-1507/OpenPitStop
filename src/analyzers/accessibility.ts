import fs from "node:fs";
import { parse } from "@babel/parser";
import { commandExists, safeExec, walkFiles } from "./util.js";
import type { ScanIssue, AccessibilityResult } from "./types.js";

const HTML_EXTS = [".html", ".htm"];
const JSX_EXTS = [".jsx", ".tsx"];
/** Cap the runtime sweep so a big static site doesn't hang the scan. */
const MAX_RUNTIME_FILES = 10;

/**
 * Accessibility analysis.
 *
 * HONEST CAVEATS (read before trusting these numbers):
 *
 * - Real runtime a11y testing (pa11y / axe-core) needs a LIVE page — a URL or a
 *   served build. A plain `pitstop scan` must not boot a long-lived dev server,
 *   so we only run runtime tools against static HTML files that already exist in
 *   the repo. If the app needs a build+serve step (Vite, webpack, etc.), runtime
 *   testing here is NOT attempted, and we say so in the note.
 * - The static JSX lint below is the reliable fallback. It is a light structural
 *   pass over JSX source (not a real DOM), so it can only catch obvious gaps:
 *   missing alt text, interactive elements without an accessible label, and
 *   non-semantic clickable `<div>`/`<span>`. It is NOT a substitute for running
 *   axe against the rendered page. Treat it as a triage signal, not a verdict.
 */
export function analyzeAccessibility(repo: string): AccessibilityResult {
  const htmlFiles = walkFiles(repo, HTML_EXTS);
  const jsxFiles = walkFiles(repo, JSX_EXTS);

  const skipped = (note: string): AccessibilityResult => ({
    status: "skipped",
    note,
    issues: [],
  });

  if (htmlFiles.length === 0 && jsxFiles.length === 0) {
    return skipped("no HTML or JSX found in repo");
  }

  // ---- Runtime path: static HTML only, needs the tool installed ----
  if (htmlFiles.length > 0) {
    if (commandExists("pa11y")) {
      const res = runStaticHtml(repo, htmlFiles, "pa11y");
      if (res) return res;
    }
    if (commandExists("axe")) {
      const res = runStaticHtml(repo, htmlFiles, "axe");
      if (res) return res;
    }
  }

  // ---- Static JSX lint fallback ----
  if (jsxFiles.length > 0) {
    const issues: ScanIssue[] = [];
    for (const f of jsxFiles) {
      let content: string;
      try {
        content = fs.readFileSync(f, "utf8");
      } catch {
        continue;
      }
      issues.push(...lintJsx(content, f, repo));
    }
    return {
      status: "ok",
      engine: "static-jsx",
      checked: { type: "jsx", count: jsxFiles.length },
      note:
        htmlFiles.length > 0
          ? "no pa11y/axe runtime tool installed for the static HTML; static JSX lint used instead"
          : "static JSX lint used (no live page to test at scan time)",
      issues,
    };
  }

  return skipped(
    "no pa11y/axe installed for the static HTML files, and no JSX to lint statically",
  );
}

/* ------------------------------------------------------------------ */
/* Runtime (static HTML)                                               */
/* ------------------------------------------------------------------ */

type Tool = "pa11y" | "axe";

/** Run the tool over up to MAX_RUNTIME_FILES static HTML files. */
function runStaticHtml(
  repo: string,
  htmlFiles: string[],
  tool: Tool,
): AccessibilityResult | null {
  const issues: ScanIssue[] = [];
  for (const f of htmlFiles.slice(0, MAX_RUNTIME_FILES)) {
    const r =
      tool === "pa11y"
        ? safeExec("pa11y", ["--json", f], repo, 120000)
        : safeExec("axe", [f, "--json"], repo, 120000);
    if (r.code !== 0 || !r.stdout) continue;
    try {
      const parsed = JSON.parse(r.stdout);
      issues.push(...(tool === "pa11y" ? parsePa11y(parsed, f) : parseAxe(parsed, f)));
    } catch {
      /* unparseable run — skip this file */
    }
  }
  if (issues.length === 0) return null;
  return {
    status: "ok",
    engine: tool,
    checked: { type: "html", count: htmlFiles.slice(0, MAX_RUNTIME_FILES).length },
    issues,
  };
}

function parsePa11y(arr: any[], file: string): ScanIssue[] {
  const out: ScanIssue[] = [];
  for (const item of arr) {
    const severity =
      item.type === "error" ? "high" : item.type === "warning" ? "medium" : "low";
    out.push({
      type: "a11y",
      severity,
      file,
      description: `${item.code}: ${item.message}${item.selector ? ` (${item.selector})` : ""}`,
      sourceTool: "pa11y",
      confidence: "indicated",
    });
  }
  return out;
}

function parseAxe(json: any, file: string): ScanIssue[] {
  const out: ScanIssue[] = [];
  for (const v of json?.violations ?? []) {
    const impact = v.impact ?? "moderate";
    const severity =
      impact === "serious" || impact === "critical"
        ? "high"
        : impact === "moderate"
          ? "medium"
          : "low";
    out.push({
      type: "a11y",
      severity,
      file,
      description: `${v.id}: ${v.help ?? v.description ?? ""}`,
      sourceTool: "axe",
      confidence: "indicated",
    });
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* Static JSX structural pass (the reliable fallback)                  */
/* ------------------------------------------------------------------ */

/**
 * Babel parses the real JSX tree, so comments, string literals, template
 * literals and expression children cannot be mistaken for markup. The previous
 * hand-written scanner had to balance quotes and braces itself and still
 * treated a translation call as empty text. The AST is also linear: no
 * per-element line scans or all-element descendant searches.
 */
interface AttrState {
  present: boolean;
  dynamic: boolean;
  value: string;
  node: any;
}

interface JsxInfo {
  node: any;
  /** Lowercase tag name for DOM elements, empty for custom components. */
  tag: string;
  dom: boolean;
  line: number;
  attrs: Map<string, AttrState>;
  parent?: JsxInfo;
  children: JsxInfo[];
  hidden: boolean;
  directText: string;
  directUnknown: boolean;
  text: string;
  unknownText: boolean;
  hasNamedDescendant: boolean;
  hasDialogDescendant: boolean;
}

const INTERACTIVE = new Set(["a", "button", "input", "select", "textarea", "summary"]);
const BUTTON_INPUTS = new Set(["button", "submit", "reset"]);

function parseSource(content: string): any {
  try {
    return parse(content, {
      sourceType: "unambiguous",
      errorRecovery: true,
      plugins: ["typescript", "jsx", "decorators-legacy", "classProperties", "importAttributes"],
    });
  } catch {
    // Unparseable source is an analysis gap, not a reason to invent findings.
    return null;
  }
}

function jsxName(node: any): string {
  if (!node) return "";
  if (node.type === "JSXIdentifier") return String(node.name);
  if (node.type === "JSXNamespacedName") return jsxName(node.namespace) + ":" + jsxName(node.name);
  if (node.type === "JSXMemberExpression") return jsxName(node.object) + "." + jsxName(node.property);
  return "";
}

const SIMPLE_LITERAL_TYPES = new Set(["StringLiteral", "NumericLiteral", "BooleanLiteral"]);

function templateLiteralText(node: any): { value: string; dynamic: boolean } {
  if (node.expressions?.length) return { value: "", dynamic: true };
  return {
    value: String(node.quasis?.[0]?.value?.cooked ?? node.quasis?.[0]?.value?.raw ?? ""),
    dynamic: false,
  };
}

function literalText(node: any): { value: string; dynamic: boolean } {
  if (!node) return { value: "", dynamic: false };
  if (SIMPLE_LITERAL_TYPES.has(node.type)) return { value: String(node.value ?? ""), dynamic: false };
  switch (node.type) {
    case "NullLiteral":
      return { value: "", dynamic: false };
    case "TemplateLiteral":
      return templateLiteralText(node);
    case "JSXExpressionContainer":
      return literalText(node.expression);
    case "JSXEmptyExpression":
    case "JSXElement":
    case "JSXFragment":
      return { value: "", dynamic: false };
    default:
      return { value: "", dynamic: true };
  }
}

function attrsOf(opening: any): Map<string, AttrState> {
  const attrs = new Map<string, AttrState>();
  for (const attr of opening?.attributes ?? []) {
    if (attr?.type !== "JSXAttribute") continue;
    const name = jsxName(attr.name);
    if (!name) continue;
    const literal = literalText(attr.value);
    attrs.set(name, {
      present: true,
      dynamic: literal.dynamic,
      value: literal.value,
      node: attr.value,
    });
  }
  return attrs;
}

function attrState(info: JsxInfo, name: string): AttrState | undefined {
  return info.attrs.get(name);
}

function hasAttr(info: JsxInfo, name: string): boolean {
  return info.attrs.has(name);
}

function attrValue(info: JsxInfo, name: string): string {
  const state = info.attrs.get(name);
  return state && !state.dynamic ? state.value : "";
}

function hasNonEmptyAttr(info: JsxInfo, name: string): boolean {
  const state = info.attrs.get(name);
  if (!state) return false;
  return state.dynamic || state.value.trim().length > 0;
}

function normalizeText(value: string): string {
  return value.replace(/\s+/g, " ").trim();
}

function expressionText(expression: any): { value: string; dynamic: boolean } {
  if (!expression) return { value: "", dynamic: false };
  if (expression.type === "JSXElement" || expression.type === "JSXFragment") {
    return { value: "", dynamic: false };
  }
  const literal = literalText(expression);
  if (literal.dynamic) return literal;
  return literal;
}

function isStopCall(node: any): boolean {
  if (node?.type !== "CallExpression") return false;
  const callee = node.callee;
  if (callee?.type !== "MemberExpression" || callee.computed) return false;
  if (!["stopPropagation", "preventDefault"].includes(String(callee.property?.name ?? ""))) return false;
  return callee.object?.type === "Identifier" || callee.object?.type === "ThisExpression";
}

function isPropagationOnly(node: any): boolean {
  if (!node) return true;
  if (node.type === "JSXEmptyExpression") return true;
  if (isStopCall(node)) return true;
  if (node.type !== "ArrowFunctionExpression" && node.type !== "FunctionExpression") return false;
  const body = node.body;
  if (!body) return true;
  if (body.type === "BlockStatement") {
    return (body.body ?? []).every((statement: any) =>
      statement?.type === "ExpressionStatement" ? isStopCall(statement.expression) : false,
    );
  }
  return isStopCall(body);
}

function isDialogElement(info: JsxInfo): boolean {
  const role = attrValue(info, "role").toLowerCase();
  return role === "dialog" || role === "alertdialog" || attrValue(info, "aria-modal").toLowerCase() === "true";
}

function isBackdrop(info: JsxInfo): boolean {
  const className = attrValue(info, "className") + " " + attrValue(info, "class");
  return /(^|[\s-])(backdrop|overlay)([\s-]|$)/i.test(className);
}

function ownAccessibleName(info: JsxInfo): boolean {
  if (hasNonEmptyAttr(info, "aria-label") || hasNonEmptyAttr(info, "aria-labelledby") || hasNonEmptyAttr(info, "title")) {
    return true;
  }
  if (info.tag === "img" && hasNonEmptyAttr(info, "alt")) return true;
  if (info.tag === "input" && BUTTON_INPUTS.has(attrValue(info, "type").toLowerCase()) && hasNonEmptyAttr(info, "value")) {
    return true;
  }
  return false;
}

const JSX_SKIP_KEYS = new Set(["loc", "start", "end", "extra", "leadingComments", "trailingComments"]);

function isJsxAstNode(value: any): boolean {
  return Boolean(value && typeof value === "object" && typeof value.type === "string");
}

function walkJsxArray(
  values: any[],
  parent: JsxInfo | undefined,
  inheritedHidden: boolean,
  elements: JsxInfo[],
): void {
  for (const child of values) {
    if (isJsxAstNode(child)) walkJsxNode(child, parent, inheritedHidden, elements);
  }
}

function walkJsxGeneric(
  node: any,
  parent: JsxInfo | undefined,
  inheritedHidden: boolean,
  elements: JsxInfo[],
): void {
  for (const [key, value] of Object.entries(node)) {
    if (JSX_SKIP_KEYS.has(key)) continue;
    if (Array.isArray(value)) {
      walkJsxArray(value, parent, inheritedHidden, elements);
      continue;
    }
    if (isJsxAstNode(value)) walkJsxNode(value, parent, inheritedHidden, elements);
  }
}

function walkJsxChildren(
  children: any[] | undefined,
  parent: JsxInfo | undefined,
  inheritedHidden: boolean,
  elements: JsxInfo[],
): void {
  for (const child of children ?? []) walkJsxNode(child, parent, inheritedHidden, elements);
}

function walkJsxElement(
  node: any,
  parent: JsxInfo | undefined,
  inheritedHidden: boolean,
  elements: JsxInfo[],
): void {
  const rawTag = jsxName(node.openingElement?.name);
  const dom = /^[a-z]/.test(rawTag) && !rawTag.includes(".");
  const attrs = attrsOf(node.openingElement);
  const hidden = inheritedHidden || (attrs.get("aria-hidden")?.value ?? "").toLowerCase() === "true";
  const info: JsxInfo = {
    node,
    tag: dom ? rawTag : "",
    dom,
    line: node.loc?.start?.line ?? 1,
    attrs,
    parent,
    children: [],
    hidden,
    directText: "",
    directUnknown: false,
    text: "",
    unknownText: false,
    hasNamedDescendant: false,
    hasDialogDescendant: false,
  };
  if (parent) parent.children.push(info);
  elements.push(info);
  for (const child of node.children ?? []) walkJsxNode(child, info, hidden, elements);
  finalize(info);
}

function walkJsxExpression(
  node: any,
  parent: JsxInfo | undefined,
  inheritedHidden: boolean,
  elements: JsxInfo[],
): void {
  const expression = node.expression;
  if (!expression) return;
  if (!parent) {
    walkJsxNode(expression, parent, inheritedHidden, elements);
    return;
  }
  if (expression.type === "JSXElement" || expression.type === "JSXFragment") {
    walkJsxNode(expression, parent, inheritedHidden, elements);
    return;
  }
  const text = expressionText(expression);
  if (text.dynamic) parent.directUnknown = true;
  else parent.directText += text.value;
  walkJsxNode(expression, parent, inheritedHidden, elements);
}

function walkJsxNode(
  node: any,
  parent: JsxInfo | undefined,
  inheritedHidden: boolean,
  elements: JsxInfo[],
): void {
  if (!node || typeof node !== "object") return;
  if (node.type === "JSXText") {
    if (parent) parent.directText += String(node.value ?? "");
    return;
  }
  if (node.type === "JSXElement") {
    walkJsxElement(node, parent, inheritedHidden, elements);
    return;
  }
  if (node.type === "JSXFragment") {
    walkJsxChildren(node.children, parent, inheritedHidden, elements);
    return;
  }
  if (node.type === "JSXExpressionContainer") {
    walkJsxExpression(node, parent, inheritedHidden, elements);
    return;
  }
  if (node.type === "JSXSpreadChild") {
    if (parent) parent.directUnknown = true;
    return;
  }
  walkJsxGeneric(node, parent, inheritedHidden, elements);
}

function collectJsx(content: string): JsxInfo[] {
  const ast = parseSource(content);
  if (!ast) return [];
  const elements: JsxInfo[] = [];
  walkJsxNode(ast.program, undefined, false, elements);
  return elements;
}

function finalize(info: JsxInfo): void {
  let text = info.directText;
  let unknown = info.directUnknown;
  let named = false;
  let dialog = false;
  for (const child of info.children) {
    if (child.hidden) continue;
    text += child.text;
    unknown = unknown || child.unknownText;
    named = named || ownAccessibleName(child) || child.hasNamedDescendant;
    dialog = dialog || isDialogElement(child) || child.hasDialogDescendant;
  }
  info.text = normalizeText(text);
  info.unknownText = unknown;
  info.hasNamedDescendant = named;
  info.hasDialogDescendant = dialog;
}

function labelText(info: JsxInfo): boolean {
  for (let ancestor = info.parent; ancestor; ancestor = ancestor.parent) {
    if (ancestor.dom && ancestor.tag === "label" && !ancestor.hidden) {
      if (ancestor.text.length > 0 || ancestor.unknownText || ownAccessibleName(ancestor)) return true;
    }
  }
  return false;
}

function warningIssue(file: string, line: number, description: string): ScanIssue {
  return { type: "a11y", severity: "warning", file, line, description };
}

function collectLabelsByFor(elements: JsxInfo[]): Map<string, JsxInfo> {
  const labels = new Map<string, JsxInfo>();
  for (const element of elements) {
    if (!element.dom || element.tag !== "label" || element.hidden) continue;
    const target = attrValue(element, "htmlFor") || attrValue(element, "for");
    if (target) labels.set(target, element);
  }
  return labels;
}

function associatedLabel(info: JsxInfo, labelsByFor: Map<string, JsxInfo>): boolean {
  if (labelText(info)) return true;
  const id = attrValue(info, "id");
  if (!id) return false;
  const label = labelsByFor.get(id);
  return !!label && (label.text.length > 0 || label.unknownText || ownAccessibleName(label));
}

function isInteractiveLabelled(info: JsxInfo, labelsByFor: Map<string, JsxInfo>): boolean {
  if (ownAccessibleName(info)) return true;
  if (info.tag !== "input") return false;
  return associatedLabel(info, labelsByFor) || hasNonEmptyAttr(info, "alt");
}

function hasInteractiveText(info: JsxInfo): boolean {
  if (info.tag === "input" || info.tag === "select" || info.tag === "textarea") return false;
  return info.text.length > 0 || info.unknownText || info.hasNamedDescendant;
}

function missingAltIssue(el: JsxInfo, file: string): ScanIssue | null {
  if (el.tag !== "img" || hasAttr(el, "alt")) return null;
  return warningIssue(
    file,
    el.line,
    "<img> is missing an alt attribute (empty alt=\"\" is fine for decorative images)",
  );
}

function interactiveLabelIssue(
  el: JsxInfo,
  file: string,
  labelsByFor: Map<string, JsxInfo>,
): ScanIssue | null {
  if (!INTERACTIVE.has(el.tag)) return null;
  if (el.tag === "input" && attrValue(el, "type").toLowerCase() === "hidden") return null;
  if (isInteractiveLabelled(el, labelsByFor) || hasInteractiveText(el)) return null;
  const suffix = el.tag === "a" || el.tag === "button" ? "visible text" : "a placeholder/id";
  const description =
    "<" +
    el.tag +
    "> has no accessible label (add aria-label, aria-labelledby, title, or " +
    suffix +
    ")";
  return warningIssue(file, el.line, description);
}

function hasKeyboardHandling(el: JsxInfo): boolean {
  const tabIndex = attrValue(el, "tabIndex");
  const tabbable = hasAttr(el, "tabIndex") && (attrState(el, "tabIndex")?.dynamic || tabIndex !== "-1");
  return (
    (hasAttr(el, "onKeyDown") || hasAttr(el, "onKeyUp") || hasAttr(el, "onKeyPress")) && tabbable
  );
}

function clickableIssue(el: JsxInfo, file: string): ScanIssue | null {
  if ((el.tag !== "div" && el.tag !== "span") || !hasAttr(el, "onClick")) return null;
  const handler = el.attrs.get("onClick")?.node;
  const role = attrValue(el, "role").toLowerCase();
  if (isPropagationOnly(handler)) return null;
  if (role === "dialog" || role === "alertdialog") return null;
  if (el.hasDialogDescendant || isBackdrop(el)) return null;
  const hasKeyboard = hasKeyboardHandling(el);
  if (role.length > 0 && hasKeyboard) return null;
  if (hasKeyboard) {
    return warningIssue(
      file,
      el.line,
      "clickable <" +
        el.tag +
        "> has keyboard handling but no role — add role=\"button\" so assistive technology announces it, or use a semantic <button>/<a>",
    );
  }
  return warningIssue(
    file,
    el.line,
    "clickable <" +
      el.tag +
      "> is not keyboard-accessible — prefer a semantic <button>/<a> or add role=\"button\", tabIndex, and onKeyDown",
  );
}

export function lintJsx(content: string, file: string, _repo: string): ScanIssue[] {
  const elements = collectJsx(content);
  if (elements.length === 0) return [];
  const issues: ScanIssue[] = [];
  const labelsByFor = collectLabelsByFor(elements);
  for (const el of elements) {
    if (el.hidden || !el.dom) continue;
    const imgIssue = missingAltIssue(el, file);
    if (imgIssue) issues.push(imgIssue);
    const labelIssue = interactiveLabelIssue(el, file, labelsByFor);
    if (labelIssue) issues.push(labelIssue);
    const clickIssue = clickableIssue(el, file);
    if (clickIssue) issues.push(clickIssue);
  }
  return issues;
}
