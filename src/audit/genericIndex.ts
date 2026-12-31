import path from "node:path";
import type { GenericFileIndex, JsLiteral, JsNumber } from "./indexTypes.js";

/**
 * audit/genericIndex.ts — lexical indexing for source languages without a
 * structural parser. It extracts only what the text proves: quoted literals,
 * numeric literals, comment density, and overlong lines. It never invents a
 * function, call graph, route, or semantic finding.
 */

const HASH_ALWAYS = new Set([
  "", ".txt", ".build", ".rb", ".rake", ".php", ".phtml", ".pl", ".pm", ".t", ".raku", ".p6", ".pm6",
  ".r", ".jl", ".sh", ".bash", ".zsh", ".fish", ".ksh", ".nu", ".ps1", ".psm1",
  ".psd1", ".tcl", ".awk", ".sed", ".nim", ".cr", ".vy", ".nix", ".rego",
  ".ex", ".exs", ".eex", ".leex", ".yml", ".yaml", ".tf", ".hcl", ".nomad",
  ".graphql", ".gql", ".toml", ".conf", ".sql",
]);

/** Languages with C-style block comments. Do not apply this to every language:
 * a shell glob like `/*` must not swallow the rest of a file as a comment. */
const C_BLOCK_COMMENTS = new Set([
  ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm",
  ".cs", ".java", ".go", ".rs", ".kt", ".kts", ".swift", ".scala", ".sc", ".d",
  ".dart", ".php", ".phtml", ".sol", ".nix", ".tf", ".hcl", ".bicep", ".groovy",
  ".gvy", ".gradle", ".proto", ".vue", ".svelte", ".astro", ".sql", ".psql", ".plsql",
  ".v", ".sv", ".svh",
]);

/** Languages with `//` line comments. Perl/Ruby/Shell use operators that can
 * contain `//`, so they are deliberately excluded. */
const SLASH_COMMENTS = new Set([
  ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm",
  ".cs", ".java", ".go", ".rs", ".kt", ".kts", ".swift", ".scala", ".sc", ".d",
  ".dart", ".php", ".phtml", ".sol", ".nix", ".tf", ".hcl", ".bicep", ".groovy",
  ".gvy", ".gradle", ".proto", ".vue", ".svelte", ".astro", ".pas", ".pp",
  ".v", ".sv", ".svh",
]);

const PERCENT_COMMENTS = new Set([".erl", ".hrl", ".pro", ".p"]);
const BANG_COMMENTS = new Set([".f", ".f90", ".f95", ".f03", ".for", ".factor"]);

const DASH_COMMENTS = new Set([
  ".sql", ".psql", ".plsql", ".lua", ".hs", ".lhs", ".elm", ".ada", ".adb", ".ads",
  ".vhdl", ".vhd", ".agda", ".idr", ".lean", ".thy",
]);

const SEMICOLON_COMMENTS = new Set([
  ".clj", ".cljs", ".cljc", ".edn", ".lisp", ".lsp", ".cl", ".el", ".scm", ".ss",
  ".rkt", ".asm", ".s",
]);

/** `#` starts a preprocessor or attribute line in these languages, not a comment. */
const HASH_DIRECTIVE_EXTENSIONS = new Set([
  ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm",
  ".cs", ".java", ".go", ".rs", ".kt", ".kts", ".swift", ".scala", ".d",
  ".dart", ".vb", ".vbs",
]);

/** Languages where a single quote is not a string delimiter. */
const SINGLE_QUOTE_IS_COMMENT = new Set([".vb", ".vbs"]);
const SINGLE_QUOTE_IS_LIFETIME = new Set([".rs"]);

const LONG_LINE = 300;
const MAX_LONG_LINES = 3;

function stripComments(content: string, extension: string): { code: string; commentLines: number } {
  const hashAlways = HASH_ALWAYS.has(extension);
  const dashComments = DASH_COMMENTS.has(extension);
  const semicolonComments = SEMICOLON_COMMENTS.has(extension);
  const cBlockComments = C_BLOCK_COMMENTS.has(extension);
  const slashComments = SLASH_COMMENTS.has(extension);
  const percentComments = PERCENT_COMMENTS.has(extension);
  const bangComments = BANG_COMMENTS.has(extension);
  let out = "";
  let commentLines = 0;
  let quote: string | null = null;
  let block: "c" | "lua" | null = null;
  let _atLineStart = true;
  const length = content.length;
  for (let index = 0; index < length; index += 1) {
    const char = content[index];
    const next = content[index + 1];
    if (block === "c") {
      if (char === "*" && next === "/") {
        block = null;
        out += "  ";
        index += 1;
      } else {
        out += char === "\n" ? "\n" : " ";
        if (char === "\n") { _atLineStart = true; commentLines += 1; }
      }
      continue;
    }
    if (block === "lua") {
      if (char === "]" && next === "]") {
        block = null;
        out += "  ";
        index += 1;
      } else {
        out += char === "\n" ? "\n" : " ";
        if (char === "\n") { _atLineStart = true; commentLines += 1; }
      }
      continue;
    }
    if (quote) {
      out += char;
      if (char === "\\") {
        if (next !== undefined) { out += next; index += 1; }
      } else if (char === quote) {
        quote = null;
      } else if (char === "\n") {
        // A single-line string that reaches a newline ends here in every
        // generic language this indexer accepts.
        quote = null;
        _atLineStart = true;
      }
      continue;
    }
    if (char === "/" && next === "*" && cBlockComments) {
      block = "c";
      out += "  ";
      index += 1;
      commentLines += 1;
      continue;
    }
    if (char === "-" && next === "-" && dashComments) {
      if (extension === ".lua" && content[index + 2] === "[" && content[index + 3] === "[") {
        block = "lua";
        out += "    ";
        index += 3;
        commentLines += 1;
        continue;
      }
      while (index < length && content[index] !== "\n") { out += " "; index += 1; }
      if (index < length) { out += "\n"; _atLineStart = true; }
      commentLines += 1;
      continue;
    }
    if ((extension === ".vb" || extension === ".vbs") && char === "'") {
      while (index < length && content[index] !== "\n") { out += " "; index += 1; }
      if (index < length) { out += "\n"; _atLineStart = true; }
      commentLines += 1;
      continue;
    }
    if (char === "#" && hashAlways && !HASH_DIRECTIVE_EXTENSIONS.has(extension)) {
      while (index < length && content[index] !== "\n") { out += " "; index += 1; }
      if (index < length) { out += "\n"; _atLineStart = true; }
      commentLines += 1;
      continue;
    }
    if (char === "%" && percentComments) {
      while (index < length && content[index] !== "\n") { out += " "; index += 1; }
      if (index < length) { out += "\n"; _atLineStart = true; }
      commentLines += 1;
      continue;
    }
    if (char === "!" && bangComments) {
      while (index < length && content[index] !== "\n") { out += " "; index += 1; }
      if (index < length) { out += "\n"; _atLineStart = true; }
      commentLines += 1;
      continue;
    }
    if (char === ";" && semicolonComments) {
      while (index < length && content[index] !== "\n") { out += " "; index += 1; }
      if (index < length) { out += "\n"; _atLineStart = true; }
      commentLines += 1;
      continue;
    }
    if (char === "/" && next === "/" && slashComments) {
      while (index < length && content[index] !== "\n") { out += " "; index += 1; }
      if (index < length) { out += "\n"; _atLineStart = true; }
      commentLines += 1;
      continue;
    }
    if (char === "\"" || char === "\'" || char === "`") quote = char;
    out += char;
    if (char === "\n") _atLineStart = true;
    else if (char !== " " && char !== "\t" && char !== "\r") _atLineStart = false;
  }
  return { code: out, commentLines };
}

function stringLiterals(lines: string[], extension: string): JsLiteral[] {
  const strings: JsLiteral[] = [];
  const singleQuoteIsCode = SINGLE_QUOTE_IS_COMMENT.has(extension) || SINGLE_QUOTE_IS_LIFETIME.has(extension);
  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    const line = lines[lineIndex];
    let index = 0;
    while (index < line.length) {
      const quote = line[index];
      if (singleQuoteIsCode && quote === "'") { index += 1; continue; }
      if (quote !== "\"" && quote !== "\'" && quote !== "`") { index += 1; continue; }
      const start = index + 1;
      let end = start;
      while (end < line.length && line[end] !== quote) {
        end += line[end] === "\\" ? 2 : 1;
      }
      const value = line.slice(start, Math.min(end, line.length));
      if (value) strings.push({ value, line: lineIndex + 1, inFunction: true });
      index = end + 1;
    }
  }
  return strings;
}

/** Numbers inside quoted literals are text (versions, ports, ids), not code. */
function maskStringContents(lines: string[], extension: string): string[] {
  const singleQuoteIsCode = SINGLE_QUOTE_IS_COMMENT.has(extension) || SINGLE_QUOTE_IS_LIFETIME.has(extension);
  return lines.map((line) => {
    let out = "";
    let quote: string | null = null;
    for (let index = 0; index < line.length; index += 1) {
      const char = line[index];
      if (quote) {
        out += " ";
        if (char === "\\") {
          if (index + 1 < line.length) { out += " "; index += 1; }
        } else if (char === quote) {
          quote = null;
        }
        continue;
      }
      if ((char === "\"" || char === "`" || (char === "'" && !singleQuoteIsCode))) {
        quote = char;
        out += char;
      } else {
        out += char;
      }
    }
    return out;
  });
}

function numericLiterals(lines: string[]): JsNumber[] {
  const numbers: JsNumber[] = [];
  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    const line = lines[lineIndex];
    const pattern = /\b(\d+(?:\.\d+)?)\b/g;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(line)) !== null) {
      const value = Number(match[1]);
      if (Number.isFinite(value)) numbers.push({ value, line: lineIndex + 1, inFunction: true });
    }
  }
  return numbers;
}

export function parseGenericFile(file: string, content: string): GenericFileIndex {
  const extension = path.extname(file).toLowerCase();
  const { code, commentLines } = stripComments(content, extension);
  const codeLines = code.split(/\r?\n/);
  const sourceLines = content.split(/\r?\n/);
  const longLines: { line: number; length: number }[] = [];
  for (let lineIndex = 0; lineIndex < codeLines.length; lineIndex += 1) {
    const measured = codeLines[lineIndex].trimEnd().length;
    if (measured <= LONG_LINE) continue;
    if (sourceLines[lineIndex]?.includes("data:") || sourceLines[lineIndex]?.includes("base64,")) continue;
    longLines.push({ line: lineIndex + 1, length: measured });
    if (longLines.length >= MAX_LONG_LINES) break;
  }
  return {
    file,
    lines: codeLines.length,
    strings: stringLiterals(codeLines, extension),
    numbers: numericLiterals(maskStringContents(codeLines, extension)),
    longLines,
    commentLines,
  };
}
