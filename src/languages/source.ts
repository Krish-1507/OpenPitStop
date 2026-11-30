import path from "node:path";
import { LANGUAGE_ADAPTERS } from "./adapters.js";

/**
 * Universal source-file recognition. Known adapters keep their deeper parser;
 * every other source language is still indexed with honest lexical coverage.
 * This is deliberately a source-file list, not a list of every text file:
 * manifests, lockfiles, documentation and data are not executable code.
 */

const GENERIC_LANGUAGE_BY_EXTENSION: Record<string, string> = {
  ".inl": "C++",
  ".ipp": "C++",
  ".tpp": "C++",
  ".m": "Objective-C / MATLAB",
  ".mm": "Objective-C++",
  ".scala": "Scala",
  ".sc": "Scala",
  ".clj": "Clojure",
  ".cljs": "ClojureScript",
  ".cljc": "Clojure",
  ".edn": "Clojure data",
  ".lisp": "Common Lisp",
  ".lsp": "Common Lisp",
  ".cl": "Common Lisp",
  ".el": "Emacs Lisp",
  ".scm": "Scheme",
  ".ss": "Scheme",
  ".rkt": "Racket",
  ".ex": "Elixir",
  ".exs": "Elixir",
  ".eex": "Elixir template",
  ".leex": "Elixir template",
  ".erl": "Erlang",
  ".hrl": "Erlang",
  ".fs": "F#",
  ".fsx": "F#",
  ".fsi": "F#",
  ".lua": "Lua",
  ".pl": "Perl",
  ".pm": "Perl",
  ".t": "Perl test",
  ".raku": "Raku",
  ".p6": "Raku",
  ".pm6": "Raku",
  ".r": "R",
  ".jl": "Julia",
  ".sol": "Solidity",
  ".vy": "Vyper",
  ".zig": "Zig",
  ".nim": "Nim",
  ".nims": "Nim",
  ".cr": "Crystal",
  ".d": "D",
  ".di": "D",
  ".pas": "Pascal",
  ".pp": "Pascal",
  ".f": "Fortran",
  ".f90": "Fortran",
  ".f95": "Fortran",
  ".f03": "Fortran",
  ".for": "Fortran",
  ".cob": "COBOL",
  ".cbl": "COBOL",
  ".cpy": "COBOL",
  ".ada": "Ada",
  ".adb": "Ada",
  ".ads": "Ada",
  ".tcl": "Tcl",
  ".awk": "AWK",
  ".sed": "sed",
  ".ps1": "PowerShell",
  ".psm1": "PowerShell",
  ".psd1": "PowerShell data",
  ".sh": "Shell",
  ".bash": "Bash",
  ".zsh": "Zsh",
  ".fish": "Fish",
  ".ksh": "Ksh",
  ".nu": "Nushell",
  ".bat": "Batch",
  ".cmd": "Batch",
  ".vbs": "VBScript",
  ".sql": "SQL",
  ".psql": "SQL",
  ".plsql": "SQL",
  ".tf": "Terraform",
  ".tfvars": "Terraform",
  ".hcl": "HCL",
  ".nomad": "Nomad",
  ".bicep": "Bicep",
  ".cue": "CUE",
  ".dhall": "Dhall",
  ".nix": "Nix",
  ".rego": "Rego",
  ".proto": "Protocol Buffers",
  ".graphql": "GraphQL",
  ".gql": "GraphQL",
  ".thrift": "Thrift",
  ".vue": "Vue",
  ".svelte": "Svelte",
  ".astro": "Astro",
  ".elm": "Elm",
  ".purs": "PureScript",
  ".re": "ReasonML",
  ".res": "ReScript",
  ".resi": "ReScript",
  ".ml": "OCaml",
  ".mli": "OCaml",
  ".mll": "OCaml",
  ".mly": "OCaml",
  ".hs": "Haskell",
  ".lhs": "Haskell",
  ".agda": "Agda",
  ".idr": "Idris",
  ".lean": "Lean",
  ".thy": "Isabelle",
  ".groovy": "Groovy",
  ".gvy": "Groovy",
  ".gradle": "Gradle",
  ".asm": "Assembly",
  ".s": "Assembly",
  ".v": "Verilog / V",
  ".sv": "SystemVerilog",
  ".vhd": "VHDL",
  ".vhdl": "VHDL",
  ".svh": "SystemVerilog",
  ".coffee": "CoffeeScript",
  ".litcoffee": "CoffeeScript",
  ".wren": "Wren",
  ".io": "Io",
  ".factor": "Factor",
  ".forth": "Forth",
  ".fth": "Forth",
  ".4th": "Forth",
  ".pro": "Prolog",
  ".p": "Prolog",
  ".as": "ActionScript",
  ".hx": "Haxe",
  ".cshtml": "Razor",
  ".razor": "Razor",
  ".ejs": "EJS template",
  ".move": "Move",
  ".cairo": "Cairo",
  ".circom": "Circom",
  ".dockerfile": "Dockerfile",
};

const GENERIC_LANGUAGE_BY_FILENAME: Record<string, string> = {
  Makefile: "Make",
  makefile: "Make",
  GNUmakefile: "Make",
  Dockerfile: "Dockerfile",
  Containerfile: "Dockerfile",
  Jenkinsfile: "Jenkins pipeline",
  Rakefile: "Ruby",
  Gemfile: "Ruby",
  Vagrantfile: "Ruby",
  Brewfile: "Ruby",
  Procfile: "Procfile",
  Justfile: "Just",
  justfile: "Just",
  Taskfile: "Taskfile",
  "CMakeLists.txt": "CMake",
  "meson.build": "Meson",
  BUILD: "Bazel",
  "BUILD.bazel": "Bazel",
  WORKSPACE: "Bazel",
  "WORKSPACE.bazel": "Bazel",
  "flake.nix": "Nix",
  "default.nix": "Nix",
  "shell.nix": "Nix",
  Caddyfile: "Caddyfile",
};

const KNOWN_SOURCE_EXTENSIONS = new Set(
  LANGUAGE_ADAPTERS.flatMap((adapter) => adapter.extensions.map((extension) => extension.toLowerCase())),
);

export const GENERIC_SOURCE_EXTENSIONS: readonly string[] = Object.freeze(
  Object.keys(GENERIC_LANGUAGE_BY_EXTENSION),
);

function normalized(relativePath: string): string {
  return relativePath.replace(/\\/g, "/");
}

/** True only for a source language that does not have its own adapter. */
export function isGenericSourcePath(relativePath: string): boolean {
  const relative = normalized(relativePath);
  const extension = path.posix.extname(relative).toLowerCase();
  if (KNOWN_SOURCE_EXTENSIONS.has(extension)) return false;
  if (extension && Object.prototype.hasOwnProperty.call(GENERIC_LANGUAGE_BY_EXTENSION, extension)) return true;
  const basename = path.posix.basename(relative);
  if (Object.prototype.hasOwnProperty.call(GENERIC_LANGUAGE_BY_FILENAME, basename)) return true;
  if (basename.startsWith("Dockerfile.")) return true;
  // Extensionless executables are common in bin/ and scripts/. They are read
  // as text and skipped if they contain NUL bytes, so binaries never get in.
  if (!extension && /^(?:bin|scripts?)\//.test(relative)) return true;
  return false;
}

/** True for a file a language adapter or the generic lexical indexer can read. */
export function isSourcePath(relativePath: string): boolean {
  const extension = path.posix.extname(normalized(relativePath)).toLowerCase();
  return KNOWN_SOURCE_EXTENSIONS.has(extension) || isGenericSourcePath(relativePath);
}

/** Human label used when a generic file is grouped in coverage. */
export function genericLanguageName(relativePath: string): string {
  const relative = normalized(relativePath);
  const basename = path.posix.basename(relative);
  const byName = GENERIC_LANGUAGE_BY_FILENAME[basename];
  if (byName) return byName;
  if (basename.startsWith("Dockerfile.")) return "Dockerfile";
  const extension = path.posix.extname(relative).toLowerCase();
  const byExtension = GENERIC_LANGUAGE_BY_EXTENSION[extension];
  if (byExtension) return byExtension;
  return "Other source";
}

export function knownSourceExtensions(): string[] {
  return [...KNOWN_SOURCE_EXTENSIONS];
}
