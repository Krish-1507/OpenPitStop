import fs from "node:fs";
import path from "node:path";
import { commandExists, safeExec, walkFiles, lineOf } from "./util.js";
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

interface JsxElement {
  tag: string;
  attrs: Record<string, string>;
  selfClosing: boolean;
  innerText: string;
  line: number;
  /** Offset just after the opening tag; used to scope descendant lookups. */
  start: number;
  /** Offset just after the matching close tag (or EOF for an unclosed tag). */
  end: number;
}

/**
 * Minimal JSX structure pass. This is deliberately a light stack-based parser
 * (tag name + attributes + matching close tag + text content), not a full AST.
 * It is tolerant of most real JSX and ignores JSX comments. It is not a DOM.
 */
interface TagToken {
  kind: "open" | "close";
  tag: string;
  attrsText: string;
  start: number;
  end: number;
  selfClosing: boolean;
}

/**
 * Scan one JSX tag without being fooled by `>` inside a quoted attribute,
 * an arrow function, or another braced expression. The old regex stopped at
 * `onClick={() => ...}`, which silently dropped every attribute after it and
 * manufactured "missing label" findings on correctly labelled controls.
 */
function scanTag(content: string, at: number): TagToken | null {
  let i = at + 1;
  const closing = content[i] === "/";
  if (closing) i++;
  if (!/[A-Za-z]/.test(content[i] ?? "")) return null;

  const nameStart = i;
  while (i < content.length && /[A-Za-z0-9_.:-]/.test(content[i])) i++;
  const tag = content.slice(nameStart, i);

  if (closing) {
    while (i < content.length && content[i] !== ">") i++;
    if (i >= content.length) return null;
    return { kind: "close", tag, attrsText: "", start: at, end: i + 1, selfClosing: false };
  }

  let quote: string | null = null;
  let braces = 0;
  for (; i < content.length; i++) {
    const ch = content[i];
    if (quote) {
      if (ch === "\\") i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "{") {
      braces++;
      continue;
    }
    if (ch === "}") {
      if (braces > 0) braces--;
      continue;
    }
    if (ch === ">" && braces === 0) {
      let slash = i - 1;
      while (slash > nameStart && /\s/.test(content[slash])) slash--;
      const selfClosing = content[slash] === "/";
      const attrsText = content.slice(nameStart + tag.length, selfClosing ? slash : i);
      return { kind: "open", tag, attrsText, start: at, end: i + 1, selfClosing };
    }
  }
  return null;
}

/** Skip a balanced JSX expression, including strings and comments inside it. */
function skipBraced(content: string, at: number): number {
  let depth = 0;
  let quote: string | null = null;
  for (let i = at; i < content.length; i++) {
    const ch = content[i];
    if (quote) {
      if (ch === "\\") i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "/" && content[i + 1] === "/") {
      const newline = content.indexOf("\n", i + 2);
      i = newline === -1 ? content.length : newline;
      continue;
    }
    if (ch === "/" && content[i + 1] === "*") {
      const close = content.indexOf("*/", i + 2);
      i = close === -1 ? content.length : close + 1;
      continue;
    }
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth <= 0) return i + 1;
    }
  }
  return content.length;
}

/** Parse JSX structurally, pairing tags and keeping offsets for descendant checks. */
function parseJsx(content: string): JsxElement[] {
  const elements: JsxElement[] = [];
  const stack: JsxElement[] = [];
  let i = 0;

  while (i < content.length) {
    if (content.startsWith("{/*", i)) {
      const close = content.indexOf("*/}", i + 3);
      i = close === -1 ? content.length : close + 3;
      continue;
    }
    if (content.startsWith("<!--", i)) {
      const close = content.indexOf("-->", i + 4);
      i = close === -1 ? content.length : close + 3;
      continue;
    }
    // Do not skip braced expressions here: JSX is commonly returned from
    // inside a function body or an `items.map(...)` expression, and skipping
    // the braces would hide every element in the file.
    if (content[i] !== "<") {
      i++;
      continue;
    }

    const token = scanTag(content, i);
    if (!token) {
      i++;
      continue;
    }
    if (token.kind === "close") {
      for (let s = stack.length - 1; s >= 0; s--) {
        if (stack[s].tag === token.tag) {
          const open = stack.splice(s, 1)[0];
          open.end = token.end;
          break;
        }
      }
      i = token.end;
      continue;
    }

    const el: JsxElement = {
      tag: token.tag,
      attrs: parseAttrs(token.attrsText),
      selfClosing: token.selfClosing,
      innerText: "",
      line: lineOf(content, token.start),
      start: token.end,
      end: token.selfClosing ? token.end : content.length,
    };
    elements.push(el);
    if (!token.selfClosing) stack.push(el);
    i = token.end;
  }

  const hiddenRanges = elements
    .filter((el) => attr(el.attrs, "aria-hidden").toLowerCase() === "true")
    .map((el): [number, number] => [el.start, el.end]);
  for (const el of elements) el.innerText = textBetween(content, el.start, el.end, hiddenRanges);
  return elements;
}

/**
 * Visible text with tags removed and whitespace collapsed. A simple braced
 * expression is kept because `{label}` and `{"Save"}` render text; a block,
 * arrow, map, call or JSX expression is not treated as a name.
 */
function textBetween(
  content: string,
  from: number,
  to: number,
  hidden: Array<[number, number]> = [],
): string {
  let text = "";
  let i = from;
  while (i < to) {
    const hiddenRange = hidden.find(([start, end]) => i >= start && i < end);
    if (hiddenRange) {
      i = Math.min(hiddenRange[1], to);
      continue;
    }
    if (content.startsWith("{/*", i)) {
      const close = content.indexOf("*/}", i + 3);
      i = close === -1 || close >= to ? to : close + 3;
      continue;
    }
    if (content[i] === "<") {
      const token = scanTag(content, i);
      if (token) {
        i = Math.min(token.end, to);
        continue;
      }
    }
    if (content[i] === "{") {
      const end = Math.min(skipBraced(content, i), to);
      const expr = content.slice(i + 1, Math.max(i + 1, end - 1)).trim();
      if (isTextExpression(expr)) text += ` ${expr} `;
      i = end;
      continue;
    }
    text += content[i];
    i++;
  }
  return text
    .replace(/&(?:[a-z]+|#\d+|#x[0-9a-f]+);/gi, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function isTextExpression(expr: string): boolean {
  if (!expr || /[<>]|=>|\(|\)|&&|\|\||\bmap\b|\bfunction\b/.test(expr)) return false;
  return /["'`\w$]/.test(expr);
}

/** Parse a tag's attribute text into a name -> value map (values may be quoted). */
function parseAttrs(text: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  let i = 0;
  while (i < text.length) {
    while (i < text.length && /\s/.test(text[i])) i++;
    if (i >= text.length) break;
    if (text[i] === "{") {
      i = skipBraced(text, i);
      continue;
    }
    if (!/[A-Za-z_:]/.test(text[i])) {
      i++;
      continue;
    }
    const nameStart = i;
    i++;
    while (i < text.length && /[\w:.-]/.test(text[i])) i++;
    const name = text.slice(nameStart, i);
    attrs[name] = "";
    attrs[`${name}::present`] = "";
    while (i < text.length && /\s/.test(text[i])) i++;
    if (text[i] !== "=") continue;
    i++;
    while (i < text.length && /\s/.test(text[i])) i++;
    let value = "";
    const quote = text[i];
    if (quote === '"' || quote === "'" || quote === "`") {
      i++;
      const valueStart = i;
      while (i < text.length && text[i] !== quote) {
        if (text[i] === "\\") i++;
        i++;
      }
      value = text.slice(valueStart, i);
      if (i < text.length) i++;
    } else if (text[i] === "{") {
      const end = skipBraced(text, i);
      value = text.slice(i + 1, Math.max(i + 1, end - 1));
      i = end;
    } else {
      const valueStart = i;
      while (i < text.length && !/\s/.test(text[i])) i++;
      value = text.slice(valueStart, i);
    }
    attrs[name] = value;
  }
  return attrs;
}

const hasAttr = (attrs: Record<string, string>, name: string): boolean =>
  `${name}::present` in attrs;

const attr = (attrs: Record<string, string>, name: string): string =>
  (attrs[name] ?? "").trim();

const hasNonEmptyAttr = (attrs: Record<string, string>, name: string): boolean =>
  hasAttr(attrs, name) && attr(attrs, name).length > 0;

function isPropagationOnly(handler: string): boolean {
  if (!/stopPropagation|preventDefault/.test(handler)) return false;
  const body = handler
    .replace(/^[\s\S]*?=>\s*/, "")
    .replace(/\b(?:e|ev|event)\.(?:stopPropagation|preventDefault)\(\)\s*;?/g, "")
    .replace(/[{};\s]/g, "");
  return body.length === 0;
}

function isInAriaHiddenSubtree(el: JsxElement, elements: JsxElement[]): boolean {
  if (attr(el.attrs, "aria-hidden").toLowerCase() === "true") return true;
  return elements.some(
    (parent) =>
      parent !== el &&
      parent.start <= el.start &&
      parent.end >= el.end &&
      attr(parent.attrs, "aria-hidden").toLowerCase() === "true",
  );
}

function hasDialogDescendant(el: JsxElement, elements: JsxElement[]): boolean {
  return elements.some(
    (child) =>
      child !== el &&
      child.start >= el.start &&
      child.end <= el.end &&
      (attr(child.attrs, "role").toLowerCase() === "dialog" ||
        attr(child.attrs, "role").toLowerCase() === "alertdialog" ||
        attr(child.attrs, "aria-modal").toLowerCase() === "true"),
  );
}

function hasAccessibleDescendant(el: JsxElement, elements: JsxElement[]): boolean {
  return elements.some((child) => {
    if (child === el || child.start < el.start || child.end > el.end) return false;
    if (isInAriaHiddenSubtree(child, elements)) return false;
    if (child.tag.toLowerCase() === "img" && hasNonEmptyAttr(child.attrs, "alt")) return true;
    if (hasNonEmptyAttr(child.attrs, "aria-label") || hasNonEmptyAttr(child.attrs, "aria-labelledby")) return true;
    return child.tag.toLowerCase() === "svg" && hasNonEmptyAttr(child.attrs, "title");
  });
}

const INTERACTIVE = new Set(["a", "button", "input", "select", "textarea", "summary"]);

export function lintJsx(content: string, file: string, _repo: string): ScanIssue[] {
  const issues: ScanIssue[] = [];
  const elements = parseJsx(content);

  for (const el of elements) {
    if (isInAriaHiddenSubtree(el, elements)) continue;
    const tag = el.tag.toLowerCase();

    // 1) <img> without alt text. An empty alt is valid for a decorative image.
    if (tag === "img" && !hasAttr(el.attrs, "alt")) {
      issues.push({
        type: "a11y",
        severity: "warning",
        file,
        line: el.line,
        description: "<img> is missing an alt attribute (empty alt=\"\" is fine for decorative images)",
      });
    }

    // 2) Interactive controls missing an accessible name.
    if (INTERACTIVE.has(tag)) {
      const inputType = tag === "input" ? attr(el.attrs, "type").toLowerCase() : "";
      if (inputType === "hidden") continue;
      const labelled =
        hasNonEmptyAttr(el.attrs, "aria-label") ||
        hasNonEmptyAttr(el.attrs, "aria-labelledby") ||
        hasNonEmptyAttr(el.attrs, "title") ||
        (tag === "input" && hasNonEmptyAttr(el.attrs, "alt")) ||
        (tag === "input" &&
          ["button", "submit", "reset"].includes(inputType) &&
          hasNonEmptyAttr(el.attrs, "value"));
      const hasText =
        tag !== "input" && tag !== "select" && tag !== "textarea"
          ? el.innerText.length > 0 || hasAccessibleDescendant(el, elements)
          : false;
      if (!labelled && !hasText) {
        issues.push({
          type: "a11y",
          severity: "warning",
          file,
          line: el.line,
          description: `<${tag}> has no accessible label (add aria-label, aria-labelledby, title, or ${tag === "a" || tag === "button" ? "visible text" : "a placeholder/id"})`,
        });
      }
    }

    // 3) Non-semantic clickable <div>/<span>.
    //
    // A backdrop, a modal wrapper, or a dialog's stopPropagation container is
    // not a keyboard control. Flagging those as "make it a button" was pure
    // noise. Only flag an actual click target that has no keyboard path.
    if ((tag === "div" || tag === "span") && hasAttr(el.attrs, "onClick")) {
      const handler = attr(el.attrs, "onClick");
      const role = attr(el.attrs, "role").toLowerCase();
      const hasKeyboard =
        (hasAttr(el.attrs, "onKeyDown") ||
          hasAttr(el.attrs, "onKeyUp") ||
          hasAttr(el.attrs, "onKeyPress")) &&
        hasAttr(el.attrs, "tabIndex");
      if (!handler || isPropagationOnly(handler)) continue;
      if (role === "dialog" || role === "alertdialog") continue;
      if (hasDialogDescendant(el, elements)) continue;
      if (role.length > 0 && hasKeyboard) continue;
      issues.push({
        type: "a11y",
        severity: "warning",
        file,
        line: el.line,
        description: `clickable <${tag}> is not keyboard-accessible — prefer a semantic <button>/<a> or add role="button", tabIndex, and onKeyDown`,
      });
    }
  }
  return issues;
}