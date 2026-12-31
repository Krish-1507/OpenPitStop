# Real-world readiness

Status: OpenPitStop **1.16.0**. This page is deliberately less flattering than the
README quickstart. It records what has been tested, what has not, and how to decide
whether a result applies to your repository.

## What is established

- The repository test suite covers the CLI, analyzers, audit scoring, evidence,
  verification, update flow, language adapters and failure paths. Tests are deterministic
  where possible and do not call live external services.
- Curated fixtures exercise real repository shapes: TypeScript and Python services, a
  Go module, a Rust crate, a mixed-language repository, an empty repository, an unreadable
  manifest and a monorepo with declared workspaces.
- CI runs install, typecheck, build and tests on Linux and Windows with Node 22.
- `pitstop scan` always writes sealed evidence and a Markdown report; skipped and failed
  checks remain visible instead of being counted as passes.
- The optional CI gate (`--fail-on`, `--min-score`) fails on failed or errored checks and
  fails closed when no source file can be audited.
- `pitstop review` writes a diff-scoped Markdown/JSON packet and distinguishes findings on
  changed lines from findings elsewhere in changed files; it explicitly does not run tests,
  build or verification and is not a merge gate.
- `.pitstop/profile.json` is validated and auto-loaded by `scan` and `gate`; CLI flags
  override it and invalid profiles fail before analysis.

These are engineering checks. They are not an independent audit, a penetration test or
evidence that a particular application is secure.

## What is not established

- **No field study.** There is a pinned external corpus (`pitstop bench-external`: three
 third-party applications, twelve adjudicated labels, 12/12 detected, no false positive inside
 the measured scope). Twelve labels on three repositories — two JavaScript and one Python —
 is a case study, not a random sample, and it says nothing about score calibration on large
 repositories or about the Go, Ruby, PHP, Java and C# stacks.
- **Score calibration is unmeasured.** No run has compared the OpenPitStop Score with
 human ratings across a random sample of large third-party repositories.
- **No independent security review.** The threat model, probe safety and report redaction
  have not been reviewed by an external security team.
- **Semantic parity is JS/TS-only.** Generic audit coverage is lexical. An
  optional tree-sitter grammar can provide a structural parse in `pitstop languages`, but the
  audit still does not build a faithful import graph or call graph, and it labels the result
  `semantic: lexical`.
- **No universal build system.** Root build markers are detected. Custom configure steps,
  generated sources, proprietary toolchains and nested build files can require manual
  instructions, and the tool will report that instead of guessing.
- **No popularity claim.** Stars, forks and demo views are not evidence of correctness,
  adoption or fitness for production.

## Language depth

| Language family | Detection | Parsing | Imports / call graph | Security checks |
|---|---|---|---|---|
| JavaScript / TypeScript | AST-aware | Babel parser | Yes, where imports resolve | Static patterns, dependency checks, optional probes |
| Python | AST-aware when a local interpreter is available | Standard-library `ast`, lexical fallback otherwise | Import-aware when parsed | Static patterns and selected probes |
| Go, Rust, Java, C#, Ruby, PHP, Dart, Swift, C/C++, shell and others | Lexical audit | Text and language-specific patterns; optional tree-sitter parser when installed | No general call graph | Pattern-visible issues only; disclosed as lexical |

The `pitstop languages` output states the semantic level for each detected language.
Do not read a lexical result as a structural result.

## Security scope

Built-in checks target common, inspectable classes: hardcoded secrets, dangerous
dynamic execution, weak cryptography, SQL construction, path handling, permissive CORS,
cookie flags, missing headers, dependency advisories and selected local probes. The
optional ledger mode boots a configured app and sends scripted requests.

They do not replace:

- an authenticated manual penetration test;
- business-logic and authorization review;
- secret scanning with an organization-wide baseline;
- supply-chain policy, SBOM review or runtime protection;
- a mature SAST program with custom rules and triage ownership.

Probes can change application state. Use a disposable environment and read
[`docs/security.md`](security.md) before enabling ledger mode against
shared infrastructure.

## Monorepos and custom builds

OpenPitStop reads workspace declarations from `package.json`, `pnpm-workspace.yaml`,
`lerna.json`, `rush.json` and conventional Nx roots. It runs workspace test scripts only
when an actual package declares a `test` script. npm and pnpm skip packages without one;
Yarn and Bun only get a recursive command when every discovered workspace declares one.
OpenPitStop does not install dependencies.

At the repository root it recognizes Make, CMake, Bazel, Maven, Gradle, Cargo, Go, SwiftPM,
Flutter, Meson, Just, Task, Mix, Nix, Composer, Bundler and .NET markers. Only conservative
defaults are executed. CMake, Meson and Nix report the marker without inventing a configure
command. Nested build files should be run explicitly or added to a documented verification
command.

## Evaluate it in one sitting

1. Run `pitstop scan .` on a branch with no unrelated changes.
2. Open `.pitstop/scan-latest.md` and inspect every high or critical finding in the source.
3. Classify each finding: confirmed, false positive, or needs context.
4. Fix one real issue and run `pitstop scan . --reuse` only if the sealed baseline still
   matches; otherwise run a fresh scan. Reuse compares a content snapshot taken before
   analysis: it narrows the race window but is not a TOCTOU proof. A file written after the
   snapshot can still change during the run, so gate a committed tree (or a CI checkout),
   not a directory another process is editing.
5. Add `pitstop scan . --fail-on high --min-score 70` to a non-blocking CI job.
6. Compare a week of results before making the job required.

Record the repository, commit, command, duration and false-positive count. That record is
more useful than a star count.

## Dynamic pen controls and trust hardening

- Dynamic probes use a deterministic canary/marker derived from a seed
  (`--seed`, `PITSTOP_PEN_SEED`, default `pitstop`) so repeated runs can be
  compared. The seed is persisted; credential values are never persisted, only
  `authConfigured`.
- Protected routes can be reached by supplying `--auth` / `--cookie` or
  `PITSTOP_PEN_AUTHORIZATION` / `PITSTOP_PEN_COOKIE`. The unauthenticated baseline
  probe still runs first so missing-auth findings remain observable. Prefer
  environment variables on shared machines so credentials do not land in shell
  history or process listings.
- The sandbox still runs inside the isolated container and attempts cleanup with
  a bounded kill plus awaited proxy shutdown. It is not a guarantee against a
  hostile process keeping OS resources open.
- Gate evidence evaluation treats a malformed sealed document as `CHEAT` rather
  than crashing, and `--require-signature` requires the nested signature status
  to be verified.

## Distribution and adoption evidence

`npm run adoption:check` verifies package metadata, README entry points, the
built CLI version and the actual `npm pack --dry-run` file list (required files
present, local state and `.env*` excluded). See [`docs/adoption.md`](adoption.md)
for the manual fresh-install smoke and the case-study protocol. The check proves
packaging consistency, not that users have adopted the tool.

## Product focus (feature-preserving ideas)

[`docs/product-focus.md`](product-focus.md) records review packets and policy
profiles as shipped in 1.16.0; guided next actions, evidence timeline and MCP
playbooks remain additive ideas. None remove or weaken existing analyzers, proofs
or gate semantics.

## What stronger evidence would look like

- A reproducible benchmark on a random, version-pinned sample of public repositories.
- Precision and recall measured by humans against a documented ground truth.
- Time-to-first-useful-result and false-positive rate reported by independent teams.
- A third-party review of the probe sandbox, evidence sealing and report redaction.
- Regression fixtures for every fixed false positive.

Until then, treat OpenPitStop as a fast local check with visible limits, not as a
security guarantee or a replacement for existing controls.

## Report a gap

Open an issue with the repository shape (languages, package manager, workspace layout),
the exact command, the observed output and whether the finding was a false positive or a
miss. Do not attach secrets or production data. Reproducible gaps are the most valuable
contribution.
