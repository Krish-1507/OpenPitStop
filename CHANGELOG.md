# Changelog

All notable changes to this project are documented here.

## [1.16.0] - 2026-12-31

### Added

- `pitstop review [ref-or-repo]` reviews the working tree (including untracked files)
  against a base ref, separates changed-line findings from changed-file findings, and
  writes a PR-ready Markdown packet plus sealed JSON evidence (`review-latest.md` /
  `review-latest.json`). Quick review mode explicitly excludes tests, build, flakiness
  and the verification stack. See `docs/review.md`.
- Repository policy profiles: `.pitstop/profile.json` is validated and auto-loaded by
  `pitstop gate` and `pitstop scan`, with CLI flags taking precedence. `--profile [path]`
  overrides the default path. Supports gate `score`, `strict`, `require`,
  `requireSignature` and scan `failOn` / `minScore`. See `docs/policy-profile.md`.
- Expanded built-in static security coverage for Rust, C/C++ (including `.h`/headers),
  Go, Java/Kotlin, plus the broader supported source-extension set, with regression tests
  for dynamic shell commands and unsafe C string functions. Test-path precision now
  recognizes Go, Rust, C/C++, Java, Kotlin, C#, PHP and Ruby conventions. These remain
  pattern rules, not dataflow proof. See `docs/languages.md`.
- Committed `.pitstop/suppressions.json` and `.pitstop/audit-suppress.json` so this
  repository's intentional fixtures and by-design patterns are excluded from its own
  score without weakening the rules for user code. Findings are fingerprint-scoped and
  every entry carries a written reason.

### Changed

- Natural-language `pitstop ask "review my changes"` now routes to the dedicated
  `pitstop review` packet; `full engineering review` still routes to `flow`.
- Hardened the static security scanner: command-injection matching is now line-scoped
  and ignores `execFileSync` (argv-safe by construction), and cache/repro-id hashing is
  no longer reported as a weak-hash finding. `pitstop drive` resolves agent binaries with
  `execFileSync` instead of a shell string.
- Broken the remaining dependency cycles without changing behavior: holdout hashing
  moved to `src/verify/suiteHash.ts`, finding types to `src/findings/types.ts`, and the
  candidate context to `src/candidateContext.ts`. `pitstop scan` now reports 0 circular
  imports.
- Relicensed from MIT to Apache-2.0. Added a `NOTICE` file, switched the
  `package.json` SPDX identifier to `Apache-2.0`, and updated the README badge,
  footer and launch copy. Releases published before this change remain available
  under their original MIT terms.
- `report --sarif` now exports active findings only. Dismissed findings stay in
  scan history and reports, but no longer appear as code-scanning alerts, because
  GitHub ignores external SARIF suppressions. The SARIF builder keeps the
  `includeSuppressed` option for callers that explicitly want them.
- The npm tarball now includes all linked documentation, including the review,
  policy-profile, MCP, repository-workflow and GitHub Action guides.
- Release publishing now uses npm trusted publishing over GitHub OIDC instead of a
  long-lived `NPM_TOKEN` secret. The publish job runs Node 24 with the current npm
  CLI, requires the protected `npm` environment, and expects the trusted publisher
  to be configured for `release.yml` on npmjs.com.

### Fixed

- The money-field rule's suggested fix no longer contains a literal request field
  that the rule itself matches, removing a self-scan false positive.

## [1.15.0] - 2026-12-05

### Added

- **TypeScript-checker-aware taint.** A second bounded dataflow pass
  (`src/analyzers/typeAwareTaint.ts`) uses the TypeScript compiler API to resolve
  the declared type behind each parameter and the symbol behind each call. A
  request value renamed to `httpReq: Request` is still a source, a helper
  imported through a re-export still resolves, and explicit numeric coercion
  (`Number`, `parseInt`, arithmetic) is tracked so a coerced value is not
  reported at SQL, command, path or redirect sinks. It shares one sink registry
  with the Babel pass (`src/analyzers/securitySinks.ts`). Bounded to 180 files,
  optional when `typescript` is unavailable, and every finding stays
  `[indicated]`; it still does not model dynamic dispatch, DI containers, eval,
  framework/database property models or cross-language flows.
- **Python external corpus.** `bench/external/corpus.json` now pins
  `stamparm/DSVW` at `9ca3c9acf3defa0a6148d40e5f5cebeb5dcbb908` with six
  human-adjudicated labels (four SQL injection, one command injection, one
  plaintext-credential authentication finding, one data exposure — the three
  line-61 labels share the login query). Combined corpus v1: three applications,
  twelve labels, 12/12 detected, 0 scoped false positives; rules-only ablation
  10/12 (83.3% recall). This is still a case study, not a field estimate and not
  a claim about Go, Ruby, PHP, Java or C#.
- **Python concatenated SQL rule.** Catches `cursor.execute` calls that build SQL
  with `+` or `%` around request values, closing the DSVW login-label miss. The
  unrelated `tests/fixture.py` example stays outside the measured scope.
- **Remote release attestation.** The release workflow builds and packs the exact
  tarball, attests it with `actions/attest-build-provenance@v2`, verifies the
  remote attestation with `gh attestation verify`, then publishes that tarball
  with provenance. It logs the SHA-256 to the workflow summary and skips an
  already-published version. This attests the published artifact at the tag; it
  is not a signature over arbitrary local gate seals.

### Changed

- Repo-level authentication and CSRF findings now point at the concrete source
  location that triggered them instead of `undefined:undefined`.
- `npm` publishing now takes the attested tarball rather than re-packing at
  publish time.

### Fixed

- `gate --require-signature` reports a forged signature as `CHEAT` (exit 2)
  instead of `FAILED`; `share` and `honesty` no longer present an invalid
  signature as signed.
- PR CI scans before generating SARIF, so the uploaded report is not empty,
  and it skips the comment step when a fork PR has no write token.
- `pitstop ci` removes its temporary base snapshot on every failure path.
- Exported arrow and `const` functions are registered once by the taint pass,
  and the new analyzer/benchmark/evidence files keep normal indentation.

### Limits still stated

- Twelve labels on three small applications are not a field study. The TypeScript
  checker resolves types and symbols but does not prove runtime validation, and
  the Python corpus exercises one small application, not the language.
- Gate evidence seals remain Ed25519-signed local evidence. GitHub build
  provenance covers the npm tarball; it does not attest gate seals for arbitrary
  commits.

## [1.14.0] - 2026-12-03

### Added

- **Interprocedural taint for JavaScript/TypeScript.** A new bounded AST
  dataflow pass (`src/analyzers/interproceduralTaint.ts`) follows values from
  request sources (`req`/`request`/`ctx`) through local variables, destructuring,
  function arguments, return values and inline callbacks, across local helpers,
  direct relative ESM imports and CommonJS `require`s, until they reach an open
  redirect, SSRF, command or filesystem sink. It is not type-aware and does not
  model dynamic dispatch; every finding stays `[indicated]`. On the pinned
  external corpus it adds the two labels the pattern rules miss (NodeGoat SSRF,
  Goof open redirect) with no new false positives.
- **External pinned-repository benchmark** — `pitstop bench-external` (also
  `npm run bench:external`). Pins third-party vulnerable applications to exact
  commits, adjudicates labels by reading the source, and reports measured
  precision and recall with an explicit `--no-taint` ablation. The report
  records which engines produced the numbers. Corpus v1: NodeGoat and Snyk Goof,
  6 labels, 6 detected, 0 false positives; the rules alone detect 4 of 6.
- **Ed25519 evidence signing** — `pitstop evidence-keygen` writes a local
  key pair; seals are signed over their canonical metadata and
  `pitstop check-evidence` reports `verified` / `invalid` / `unverifiable` /
  `absent` against a pinned public key. `pitstop gate --require-signature`
  fails closed: an invalid signature is `CHEAT` (exit 2), a missing or
  unverifiable one is `FAILED` (exit 1).
- **Go and Rust dependency graphs** — module imports for Go and `mod`/`#[path]`/
  `use crate::`/`super::`/`self::` for Rust, with the same cycle and fan-in
  reporting as the JS/TS/Python graphs.

### Changed

- `docs/languages.md`, `docs/benchmark.md`, `docs/audit.md` and
  `bench/external/README.md` state exactly what the dataflow pass covers and what
  it does not, including that the fixtures in `pitstop bench` exercise the rule
  stage only.

## [1.13.0] - 2026-12-01

### Added

- A tag-driven release workflow now verifies that the tag, `package.json`,
  `package-lock.json` and `CHANGELOG.md` agree, runs typecheck and the full
  suite, publishes to npm with provenance and only then creates the GitHub
  Release. Re-running a failed release skips an already-published version, so
  the GitHub Release step can be retried safely. The publish credential lives
  in the protected `npm` environment; see `docs/release-controls.md`.
- `pitstop --help` starts with a short "Start here / Verify a change /
  Integrate" map instead of an undifferentiated wall of commands.

### Changed

- Pull-request CI now exports the sealed scan as SARIF and uploads it with
  `github/codeql-action/upload-sarif`, so findings appear as code-scanning
  alerts on the PR (same-repository branches only; fork tokens are read-only).
- `scripts/release-check.mjs` and `npm run release:check -- vX.Y.Z` fail
  closed on a tag/version/lockfile/changelog mismatch before npm is touched.

### Fixed


- The static JSX accessibility pass now uses Babel's JSX AST instead of a
  hand-written tag scanner. Comments, string literals and template literals
  cannot be mistaken for markup; `{t("common.save")}` and other non-empty
  expressions are treated as an unknown-but-present name; wrapping labels and
  `htmlFor`/`id` pairs count; a plain click-to-close backdrop is not a
  control; and a keyboard handler without a role now says the role is missing
  rather than claiming the control is not keyboard-accessible. The AST is
  linear: an 8k-element / 245 KB component scans in well under a second
  instead of taking 8.8 seconds.
- A skipped category no longer vanishes from the headline. Tests and security
  are required signals: missing tests cap the OpenPitStop Score at 59, missing
  security at 69, and both at 49; a skipped dependency graph caps it at 79, and
  an older or incomplete persisted record that omits the graph field is treated
  the same way rather than scoring as a clean pass. The cap and its reasons are
  printed next to the score, and `REPO FULLY FIXED` is withheld until every
  required signal is measured.
- A confirmed `no-tests` audit finding now caps the structural audit score at
  50, so a repository with zero tests cannot receive a near-perfect overall
  grade. The audit headline is labelled "Structural audit" so it cannot be
  mistaken for the separate OpenPitStop Score.
- Repository-level dependency findings are no longer collapsed into one, and
  npm audit results keep one finding per advisory instead of only the first
  title for each vulnerable package. A real portfolio scan expands 24
  vulnerable package entries to 62 advisory findings (3 low, 7 moderate,
  50 high, 2 critical); when npm reports only a dependency chain, the
  package-level entry is still kept.
- Windows compiler and ESLint paths keep their backslashes, drive letter, line
  and column, including drive paths with spaces such as
  `D:\KrishJ Web Portfolio\project\src\App.tsx(12,5)`. Regression tests cover
  the spaced path, `C:\repo\src\a.ts:4:7`, and an ESLint-style path with the
  location on the following line.
- Web bundle size measures JavaScript and CSS only. The total build output is
  reported separately, so a 3.4 MB `dist/` containing PDFs no longer appears
  as a 3.4 MB JavaScript bundle.
- TypeScript and ESLint diagnoses name the real failure: `TS6133` is an
  unused declaration, not a signature mismatch; built-in rules such as
  `prefer-const` are captured alongside scoped plugin rules, and compiler
  locations keep their line and column.
- The top-line OpenPitStop Score now includes a 15-point verification
  category. Failed typecheck, lint or build layers lower the score, a skipped layer is
  excluded rather than counted as a pass, and the box and Markdown report say
  which layer failed.
- A repository with no test declarations and no test-like files gets a
  confirmed `no-tests` audit finding, anchored to an indexed source file and
  scored through the normal deduction path. Testing can no longer score 100
  with zero tests, and the overall audit score is capped as above.

### Added

- Regression tests for the JSX scanner (comments, strings, labels, backdrops,
  keyboard/role wording and an 8k-element performance guard), Windows paths,
  per-advisory npm findings, bundle accounting, compiler/lint diagnosis,
  verification scoring, coverage caps, and the zero-test audit case.

## [1.12.0] - 2026-11-30

### Added

- `pitstop scan` is now the complete repository sweep: existing analyzers, dependency graph,
  security, duplication, tests, reliability, accessibility, DevEx, typecheck, lint, and the
  deep engineering-quality audit in one run. It prints a pass/fail/attention check matrix and
  writes sealed JSON plus a readable `.pitstop/scan-latest.md`; `--report`, `--json` and
  `--reuse` are available. Analyzer or audit failures become visible checks, never a silent
  pass or a crashed scan.
- `pitstop scan --fail-on <severity>` and `--min-score <0-100>` turn the complete scan into
  an opt-in CI gate. It exits `1` on an active finding at or above the threshold, a score
  below the minimum, or any failed/errored check, and fails closed when no source can be
  audited. The gate is stored in sealed JSON and shown in `.pitstop/scan-latest.md`.
- Monorepo and custom-build awareness. Declared npm, pnpm, Yarn (Classic and Berry) and Bun
  workspaces are discovered, and workspace test scripts run through one recursive command.
  Root Make, CMake, Bazel, Maven, Gradle, Cargo, Go, SwiftPM, Flutter, Meson, Just, Task,
  Mix, Nix, Composer, Bundler and .NET markers are reported; only conservative defaults run.
- Node's built-in test runner is detected from a `node ... --test` package script, so a repo
  using `node:test` gets measured test counts and reliability runs instead of "no framework".
- Universal source-language audit coverage. JavaScript/TypeScript uses Babel. Python uses an
  indentation-aware lexical index in the audit; only the `languages` structural map runs the
  standard-library AST in an isolated interpreter. Every other recognized source language is
  indexed lexically for comment/string/number shapes, hardcoded URLs and paths, repeated magic
  numbers and long lines. Coverage labels those `semantic: "lexical"` and explicitly states that
  no AST, call graph, route graph or language-specific semantics exist. Known adapters keep
  their real language label.
- Natural language at the top level: `pitstop find vulnerabilities`, `pitstop scan everything`
  and `pitstop audit engineering quality` route through a fixed local argv builder. Unknown
  phrases become `ask` only when the intent router recognizes them; shell text is never run.
- `pitstop update` and the standalone `pitstop-update` binary check the npm registry, update
  the detected global or local installation (npx gets explicit guidance), verify the installed
  version, and print exactly `You're up to date with OpenPitStop!!` when current. `--check`,
  `--json`, `--force`, `--dry-run`, `--tag` and `--registry` are supported.
- `pitstop audit`: a whole-repository Deep Codebase Intelligence review that runs beside
  the five existing phases rather than replacing them. It builds a cached repository index,
  measures correctness, maintainability, architecture, performance, readability, type safety,
  security and testing, predicts risks with assumptions and confidence, and emits a sealed
  15-section Markdown/JSON report.
- `--mode quick|deep|full`: bounded, disclosed passes. Quick skips security, churn and full
  analyzers; full adds the existing security, test, reliability and build/perf analyzers.
- A traceable Engineering Quality Score: fixed category weights, severity/confirmation/
  confidence factors, per-category diminishing returns, a disclosed severity cap, and a
  `score.deductions` entry for every point. Unmeasured categories are excluded and the
  remaining weights are re-normalised.
- Stable finding fingerprints and a `new` / `existing` / `resolved` / `suppressed` lifecycle
  against a sealed baseline; a finding without a symbol is anchored to its measured text, so
  inserting an unrelated line does not make it look resolved and then regressed; `--fail-on`
  for CI; scoped local suppressions with expiry.
- `--fix-plan` writes a sealed, line-checked plan of deterministic patches. `--apply --yes`
  runs it in a separate git worktree, verifies the plan digest and exact line content, runs
  repository verification commands, re-audits and reports the after score plus resolved/
  regression deltas only when the sealed baseline and the deep re-audit are comparable
  complete all-category views. Without `--yes` it refuses; the source tree is never edited
  and nothing is committed.
- A dedicated evaluation suite (`pitstop audit . --eval`) with eight scenarios, positive
  expectations and negative controls; it checks recall, precision, score bounds, coverage
  disclosure, all 15 sections, evidence completeness, deduplication, score traceability and
  determinism.
- `test/audit.test.ts`, `test/auditEval.test.ts`, `test/scanComplete.test.ts`,
  `test/update.test.ts` and [the audit guide](docs/audit.md).
- The audit score confidence now accounts for unreadable files/directories, budget skips,
  security fallback and truncated duplication, not only parser and language gaps.

### Changed

- Removed every GIF asset and README GIF embed. The README now links a compressed
  90-second `Launch Video.mp4` before the quickstart and adds a blunt maturity and
  limits section instead of implying field validation.
- The audit index ignores dot-directories, preventing self-scans of `.tmp-dist`, `.pitstop`
  and editor state. It no longer special-cases this project's `bench`, `templates` or
  `demo-repo` fixture names, so user code under those ordinary directories is audited.
- Scope paths must resolve inside the repository; outside paths are rejected.
- JavaScript/TypeScript `any` counting now includes parameter and return annotations, not
  only expressions in the function body.
- Binding-use analysis counts type references in signatures, local exports, named
  re-exports, and used namespace imports; an `export *` target is treated as potentially
  reachable instead of every export being called unused. A regex `.test()` call is no
  longer mistaken for a test declaration, and an Array `find()` is no longer mistaken for
  a database call.
- The score section states that only displayed findings deduct points when a run is
  bounded, and per-rule cap warnings report how many findings were actually shown after
  the global budget rather than the pre-budget count.
- The report records the requested scope and effective file budget and repeats both in its
  reproduce command, so a scoped or budget-limited result is not mistaken for a full run.
- Structured evidence details and security descriptions are redacted like excerpts; security
  findings from files outside the indexed scope or budget are discarded, and a failed
  security analyzer removes security from the score instead of scoring it clean.
- Fix application rejects protected/symlinked targets, skips verification when nothing
  applied, carries suppressions/boundaries into the worktree, and does not invent regression
  deltas without a complete sealed baseline.
- The shared seal is now `pitstop-canonical-sha256-v2`: it includes nested finding and risk
  `evidence`, closing the gap a top-level-only digest left. Audit reports also keep an
  independent `contentDigest`. Older `-v1` reports remain readable with the nested-evidence
  limitation stated. Fix-plan creation refuses a report whose seal or content digest does not
  verify.
- Credential redaction covers quoted values, authorization schemes and env-style secret
  labels; a failed full analyzer or missing full stack marks the run incomplete instead of
  claiming a whole-repository view.
- External command capture retries through temporary file descriptors when a restricted
  environment cannot create stdout/stderr pipes; this keeps full analyzers and fix-plan
  verification usable in sandboxes without changing the normal pipe path.
- The global finding budget reserves one finding per affected category before ranking the
  rest, so a noisy category cannot consume the budget and leave another category reported as
  a clean 100/100.

### Honest limits

- Static analysis, not runtime proof. Confirmed means the pattern is present, not that users
  are affected; potential and unproven findings are labelled separately.
- The audit never runs Python AST analysis: Python is indentation-aware but lexical, with no
  call graph or route graph. Only `pitstop languages` uses the standard-library AST (and only
  when a working interpreter is present). Other languages are detected and disclosed as
  `semantic: lexical`, never counted as semantically understood or clean.
- Security is pattern-based; there is no taint analysis, penetration test or dependency
  audit in this command.
- The score is sensitive to repository size, scope and the file budget. The report always
  prints coverage, confidence and limits beside it.
- The bundled evaluation fixtures are written by the same project as the rules; they are a
  regression suite, not an independent benchmark.
- Fix application starts its isolated worktree from `HEAD`; uncommitted source changes are
  not copied, so a plan made against a dirty tree can skip lines rather than guess.


## [1.11.0] - 2026-11-26

One release for the five phases built on `1.10.0`: first-run and trust, the language and
architecture layer, deeper security intelligence, senior-engineer workflows, and the detection
benchmark plus the MCP server. Each phase keeps its own entry below, including every recorded
limit, so the release notes do not claim more than the build does.

### Phase 5: MCP tools for coding agents

#### Added

- `pitstop mcp`: an MCP stdio server that exposes `pitstop_understand`, `pitstop_map`,
  `pitstop_scan`, `pitstop_release_gate`, `pitstop_reproduce` and `pitstop_bench` to any
  MCP-capable coding agent. stdin/stdout carry JSON-RPC only; diagnostics go to stderr.
- `pitstop_release_gate` returns the deterministic gate verdict over sealed evidence: the
  scan baseline, integrity detectors, every sealed verification layer and the working tree.
  The calling agent cannot supply, override or waive that verdict, and a missing, stale or
  tampered baseline fails instead of passing. The server states the rule in its `initialize`
  instructions and in the tool description, so the host agent sees it before it calls.
- Tools that write do so narrowly: `pitstop_scan` seals its baseline under `.pitstop/`, and
  `pitstop_reproduce` writes one repro test. No tool edits source, installs packages, starts
  the application or calls a model.
- [MCP guide](docs/mcp.md): tool reference, setup snippets for Claude Code, Cursor, VS Code,
  Gemini CLI, Codex CLI, OpenCode and generic stdio hosts, the intended
  understand → scan → change → reproduce → gate loop, and the limits.
- `test/mcp.test.ts` covers JSON-RPC framing (initialize, ping, notifications, unknown
  method, unknown tool, parse errors, tool failures as `isError`), protocol-version
  negotiation, `"id": null` versus a notification, `tools/call` param validation, the
  advertised tool set and its independence wording, honest failure paths, the
  `.pitstop/`-only write footprint of `pitstop_scan`, and the stdio transport (one response
  per request, silence for notifications).

#### Corrected during review

- Protocol versions are negotiated, not echoed: a host that asks for an unsupported revision
  gets `2025-06-18` back, so it cannot believe it is speaking a dialect this server does not
  implement. `"id": null` is answered as a request (only a missing `id` is a notification),
  and malformed `tools/call` params are rejected with `-32602` instead of being guessed into
  a tool name.
- `pitstop_release_gate` is fail-closed for agents: `strict` defaults to true, so `UNPROVEN`
  exits 1, and `pass` is true only for `VERIFIED`. `strict:false` restores `pitstop gate`
  CLI parity, where `UNPROVEN` exits 0.
- `npm run mcp:smoke` spawns the built binary against the seeded SQL-injection fixture and
  asserts that stdout is JSON-RPC only and carries exactly one response per request; CI runs
  it after the build, because a unit test cannot prove the binary keeps its channel clean.

#### Honest limits

- Stdio only: no network listener, no remote transport, no authentication layer of its own.
- The tools are adapters over existing CLI logic and inherit its reach. `pitstop_scan` is the
  quick pass and does not run the test suite or the build; route and architecture maps are
  leads, not reachability proof.
- MCP adds an interface, not detection. Missing verification layers are reported as
  `NOT_CONFIGURED`, never as passes; `UNPROVEN` is a fail for agents even though `pitstop
  gate` exits 0 for it without `--strict`.

### Phase 5: public benchmark

#### Added

- `pitstop bench`: a reproducible detection benchmark over the fixtures in `bench/scenarios`.
  Each fixture is a small repository plus a recorded expectation, and the command runs the
  same static security check the CLI runs. Verdicts are explicit: `detected`, `partial` and
  `missed` for vulnerable fixtures; `clean` and `noisy` for fixed and benign ones;
  `as-documented` for recorded misses and false positives; `skipped` for stacks the rules do
  not read; `survived` and `crashed` for broken repositories. `--json`, `--markdown`,
  `--filter` and `--strict` are supported.
- 22 fixtures: 8 vulnerable/fixed pairs across Node and Python (SQL injection, cleartext
  password comparison, unguarded admin route, HTML sink, inline JWT secret, command
  injection, SSRF), 1 benign near-miss, 2 documented misses, 1 documented false positive,
  1 unsupported stack and 1 broken manifest.
- Precision, recall, false passes, pair discrimination, skipped coverage and per-scenario
  runtime, each with its denominator. Documented misses and false positives are reported
  separately and kept out of the ratios; a skipped fixture is never counted as clean.
- [Benchmark methodology and current numbers](docs/benchmark.md) and
  [the fixture contract](bench/README.md).
- Benchmark fixtures are an ignored fixture directory for this repository's own `scan`,
  `understand` and security analysis, the same way `demo-repo` is, so they are not measured
  as production code.

#### Honest limits

- The fixture set is curated canonical examples, not a sample of real repositories. 100%
  precision and recall describe the recorded expectations and are not a field estimate.
- Two documented misses bound the reach: taint that crosses a helper return or a variable
  assignment before the sink is not followed by the current rules.
- One documented false positive: an HTML-escaped value written to `innerHTML` is still
  reported, and the fixture records that rather than hiding it.
- The static security check reads JS/TS, Python, Go, Ruby, PHP, Java and C#; Rust and other
  stacks are reported as skipped coverage, never as clean.
- Timing is in-process analyzer time, not CLI startup, network work, Docker isolation or
  agent calls.

### Phase 4: senior engineer workflows

#### Added

- `pitstop map --architecture`: modules with file counts, cross-module dependencies,
  import cycles, routes, entry points, external services from declared dependencies,
  schema/SQL/ORM data relationships, route-to-data flows and declared boundary
  violations. `--json` returns the same evidence. Madge and regex graphs are normalized
  to one path form, and Prisma scalar types are no longer reported as relations.
- `pitstop impact`: reverse import-graph analysis of a diff. Dependents are listed with
  their hop distance and the importer that led there; the report adds affected modules,
  routes at risk (sensitive flagged), tests matched by import edge or naming convention,
  matching boundary/protected/forbidden rules, and the checks to run in order.
  `--base`, `--to`, `--changed`, `--depth` and `--json` are supported. Repositories
  without an import graph report that dependents were not discovered, never that none
  exist.
- `pitstop plan` derives verification commands from `understand` when `--verify-command`
  is omitted, expands concrete paths and directories to files, and seals the impact it
  was written against inside `plan-latest.json`. `pitstop plan --show` prints that
  recorded impact next to the scope check.
- `pitstop understand` points at the architecture map and impact analysis as next steps.
- [Architecture and change impact](docs/architecture.md).

#### Fixed

- `regression-check` and `test` parse current Node spec-reporter output: per-test
  durations are stripped from check identity, `ℹ pass`/`ℹ fail` summary lines are read,
  and the `✖ failing tests:` section header is no longer mistaken for a failing check
  (which produced false UNPROVEN and REGRESSION verdicts).

#### Honest limits

- Import edges exist for JS/TS and Python only; dynamic requires, cross-language calls and
  runtime wiring are not edges.
- A dependent imports a changed file; that does not prove the changed line executes, and a
  matched test does not prove coverage.
- Routes and data relationships are parsed patterns and schema declarations, not live
  endpoints or queries.
- Boundary conclusions require declared configuration; deleted files are absent from the
  current graph.

### Phase 3: stronger security intelligence

#### Added

- Infrastructure security analysis for Dockerfile, Docker Compose, Kubernetes/Helm,
  Terraform, GitHub Actions, SQL and YAML/JSON configuration. Findings cover privileged
  containers, Docker socket mounts, host namespaces, hostPath, public Terraform ACLs,
  open sensitive ports, CI write-all permissions and untrusted event interpolation,
  literal secrets, and related deployment risks.
- Business-logic and access-control findings promoted from the pen static rules into
  `scan`: IDOR/broken object-level authorization, client-supplied price tampering and
  weak JWT verification. These are labeled indicated/heuristic, never proven.
- Deterministic risk scores and reachability context on security findings. The risk score
  combines severity, confidence, finding class and whether the cited file contains a
  discovered HTTP route. `pitstop inspect` and `pitstop check` show the score and state
  explicitly that route-file context is not execution proof.
- Dependency-hygiene findings: floating `*`/`latest` ranges, plain-HTTP sources,
  mutable git refs and missing lockfiles. Advisory results still come from the actual
  dependency audit.
- `check` prioritizes the highest-risk finding, preserving severity/confidence ordering
  as a tie-breaker.

#### Honest limits

- Static infrastructure checks do not prove a deployment is reachable or exploitable.
- Business-logic patterns do not prove an end-to-end workflow can be abused.
- Live proof remains the job of `pitstop pen` and its sandbox.

### Phase 2: universal language architecture

#### Added

- Language adapters for JavaScript/TypeScript, Python, Java, Go, C#/.NET, PHP, Ruby,
  C, C++, Rust, Kotlin, Swift and Dart, plus Docker, Terraform, Kubernetes, Helm,
  GitHub Actions, SQL, YAML and JSON infrastructure detection.
- Explicit support levels: `Detected`, `Parsed`, `Analyzed`, `Verified`. Verification is
  an evidence outcome and is reported `unproven` unless a supported reproduction and fix
  verification actually ran.
- Structural parsers: Babel for JS/TS and an isolated Python AST interpreter for Python.
  Optional Tree-sitter grammars are used when installed; otherwise files fall back to a
  clearly labeled heuristic and are never reported as parsed.
- `pitstop languages`: per-language parser, analyzer, test/build, framework, dependency,
  entry-point, infrastructure and tool support. `--json` returns the full report.
- `pitstop map`: candidate routes, privileged-route leads, entry points, auth/data-path
  evidence and infrastructure, with explicit limits. Routes are leads, not live proof.
- Full scans now include a `languageAnalysis` artifact and an 80-file-per-language parse
  limit; skipped files are reported instead of silently dropped.
- [Language support contract](docs/languages.md).

#### Honest limits

- Dependency graphs remain JS/TS/Python-only; other adapters mark this as unsupported.
- CodeQL, Trivy and Checkov are detected and shown in the tool plan but are not executed
  by this build. Semgrep deeper SAST remains opt-in.
- Parsing is structural, not full semantic or cross-file taint analysis.

### Phase 1: first-run experience and trust

#### Added

- Bare `pitstop` guided setup: real project and agent detection, scoped agent selection,
  an exact file preview, a permission prompt, managed-file updates, backups and rollback.
- `pitstop check quick|deep|ship`: one guided workflow with project understanding, grouped
  findings, actionable finding explanations, visible skipped checks, verification results,
  next steps and sealed `.pitstop/check-latest.json` evidence.
- `pitstop suppress`: scoped false-positive/accepted-risk/suppressed dismissals with a
  required reason, optional expiry and rule/path scope. Changed code invalidates a
  finding-specific dismissal; dismissed findings remain visible for audit.
- Versioned finding contract on every persisted scan issue: stable id, confidence, source tool,
  structured evidence, reachability, impact, reproduction, verification, references and a
  content-bound fingerprint.
- Enhanced SARIF 2.1.0 export: stable partial fingerprints, rule CWE/OWASP metadata,
  confidence/source properties, repo-relative locations and scoped suppressions.
- Reports expose suppressed findings and the exact checks that were skipped, with reasons.
- Language-adapter boundary for marker/extension detection, shared by language detection,
  onboarding and repo understanding. Existing analyzer coverage is unchanged.
- Installer flags: `--agents`, `--dry-run`, `--no-subcommands`, `--rollback`, `--json`.
  Generated files carry a managed marker; uninstall removes managed files only unless
  `--force` is explicit.
- [First-run guide](docs/first-run.md).

#### Changed

- Installing over an existing OpenPitStop-managed file creates a backup and records the
  transaction. User-authored files are never overwritten by onboarding.
- `pitstop verify` and the gate count active security findings only; scoped dismissals no
  longer lower the measured pass criteria.

#### Compatibility

- Existing `try`, `scan`, `verify`, `gate`, `flow`, `install`, `report` and `--help`
  behavior is preserved. Onboarding is additive; named commands are not redirected.

## [1.10.0] - 2026-09-25

### Added

- Candidate bindings captured before verification: source/Git/policy/engine changes and
  stale commit refs invalidate historical passing gate and explanation layers.
- Required Linux Docker isolation for live pen, ledger and security repros: no external
  network, sanitized input copy, read-only mounts, non-root execution and resource limits.
- One shared external-agent call/time/prompt budget, persisted reservations, concurrent
  and nested session refusal, repeated-failure stopping and safe quoted argv parsing.
- Optional Claude-native dollar allowance divided across the entire drive session;
  unsupported providers refuse requested dollar ceilings.
- `/pitstop find vulnerabilities in this repo` and find-and-fix routing, plus Linux CI
  fixtures for raw TCP/UDP, subprocess bypasses, host secrets and container app boot.

- Natural-language execution for repository understanding, architecture, verification,
  security, evidence and progress. Local routing uses no model calls; `--dry-run` and
  `--json` preview, while `--execute` explicitly enables writes/live attacks/agent runs.
- `gate --strict`: insufficient evidence returns nonzero. Natural-language release
  requests select strict mode.
- Content-bound scan reuse, seal and option validation, pre/post snapshots and one-hour
  expiry. Quick, stale, modified or incompatible results cannot replace full scans.
- Regression coverage for routing, cache invalidation, pen JSON semantics, patch scope,
  actual proof fields, current-stage failures and unrelated HTTP readiness responders.

### Fixed

- Autopilot now generates its fixes, uses only current patches, checks protected paths
  and plan scope, creates a branch for source edits, rechecks security and runs the
  stack/architecture/security gate. Failed verification returns a failure exit.
- Static pen findings survive missing app startup; JSON preserves failure exits and fix
  generation. Gate recognizes the actual runtime proof fields and incomplete live runs.
- Flow forwards baselines to acceptance/holdout and cannot hide a failed current stage
  behind historical passing evidence.
- Acceptance refuses an already-running service at the readiness URL and bounds response
  body reading. Short newline-terminated files generate valid patch context.
- Activity accounting excludes latest-file aliases and stops calling cache entries savings.

### Documentation

- Repositioned the README around the complete engineering workflow, with sentence-first
  onboarding, source-backed comparisons and explicit execution/evidence limitations.
- Added `docs/engineering-review.md` with the audit, research and prioritized release work.
- Clarified privacy boundaries for external tools, agent providers and repository scripts.

## [1.9.0] - 2026-08-25

The **deep verification & repo discipline release**: the referee no longer
checks whether tests pass — it checks whether the change is real, satisfies
the requirement, fits the system, breaks nothing, and was verified by
mechanisms the agent cannot see or move. The goal was never to say "verified"
more often; it was to make VERIFIED harder to obtain and more trustworthy.

The **deep verification suite** — three independent mechanisms that make a
`VERIFIED` verdict harder to obtain and more trustworthy. The goal was never to
say "verified" more often; it was to make the referee able to say NO.

### Added

- **Baseline-aware verification (`pitstop baseline-verify`).** A passing
  verification after an agent's fix proves nothing unless the same verification
  demonstrably FAILED on the broken state. The new command runs the SAME
  verification against a known-bad baseline commit (must FAIL, evidence sealed)
  and the candidate commit (must PASS) in isolated detached git worktrees, then
  compares verification identity (command + participating file hashes + env).
  Verdicts: `VERIFIED` / `FAILED` / `UNPROVEN` / `INTEGRITY_FAILURE`. Without an
  explicit `expectedFailure` predicate, a non-zero baseline exit is explicitly
  reported as insufficient (environment-vs-intended-bug is not knowable) and
  downgraded to `UNPROVEN`. Evidence is sealed with the standard
  `pitstop-canonical-sha256-v1` digest. (`src/verify/baseline.ts`,
  `src/commands/baselineVerify.ts`, 15 tests.)
- **External state verification (`pitstop state-verify`).** Do not trust the
  agent's claim about what it did. Structured claims
  (`--claim created|modified|deleted:<path>`) are checked against the actual
  filesystem and git: existence, sha256 content hash, size, line count,
  `git status --porcelain`, HEAD content (read byte-exact). Sealed BEFORE
  snapshots (`--snapshot`) give a strong before/after comparison; tracked files
  fall back to HEAD as the before-state. Detects: claimed-but-unchanged files,
  empty writes, reverts, wrong-file changes (with an "other changes observed"
  context list), whitespace-only edits, unprovable untracked modifications.
  Verdicts: `STATE_VERIFIED` / `STATE_MISMATCH` / `UNPROVEN` /
  `INTEGRITY_FAILURE`. Explicitly NOT semantic verification: it proves a state
  change occurred, never that the code is correct. (`src/verify/state.ts`,
  `src/commands/stateVerify.ts`, 28 tests.)
- **Verifier health / falsifiability (`pitstop verifier-check`).** A referee
  that cannot say NO is not a referee. The new command validates a verification
  mechanism itself: known-good state must PASS, controlled known-bad state
  (explicit `--bad-ref` or declared mutations, applied only inside temp
  worktrees) must FAIL. `VERIFIER_VALID` = falsifiable; `VERIFIER_WEAK` = the
  seeded fault passed; `VERIFIER_BROKEN` = a correct state failed. Mutations
  that touch the verification's own files are flagged honestly; unexpected
  verifier drift between the two runs is `INTEGRITY_FAILURE`. Commit references
  are resolved with `git rev-parse --verify` (a fabricated 40-hex string can no
  longer masquerade as resolvable — hardening shared with baseline-verify).
  (`src/verify/verifier.ts`, `src/commands/verifierCheck.ts`, 17 tests.)
- **Gate integration.** `pitstop gate` now folds in the newest sealed
  `baseline-verify`, `state-verify` and `verifier-check` reports: mismatches,
  unproven results and weak/broken verifiers are surfaced as gate reasons;
  tampered evidence from any of them hard-blocks. Backward compatible — with no
  such reports the gate behaves exactly as before.
- **Final holdout verification (`pitstop holdout-verify`) — anti-overfitting.**
  An agent that iterates against visible checks learns the evaluator, not the
  task. The new command runs a hidden holdout suite — defined OUTSIDE the
  candidate's modifiable workspace (explicit directory or
  `PITSTOP_HOLDOUT_HOME/<id>`) — once, at the final stage, in a fresh detached
  worktree of the candidate commit. Every suite file is hashed before and
  after execution (modification → `HOLDOUT_INTEGRITY_FAILURE`); injected
  holdout files live only in the discarded worktree; agent-facing output and
  the `.pitstop` summary are REDACTED to ids + verdicts, while full unredacted
  evidence is sealed outside the repo. With `--baseline`, the suite must FAIL
  on the known-bad baseline and PASS on the candidate — a suite that passes
  both is `HOLDOUT_UNPROVEN`. Verdicts: `HOLDOUT_PASS` / `HOLDOUT_FAIL` /
  `HOLDOUT_UNPROVEN` / `HOLDOUT_INTEGRITY_FAILURE`; the gate hard-blocks on
  FAIL/integrity failure ("visible checks PASS, holdout FAIL → NOT VERIFIED").
  (`src/verify/holdout.ts`, `src/commands/holdoutVerify.ts`, 16 tests.)
- **Verification environment sanitization (hardening).** `runVerification` now
  strips the parent test-runner context (`NODE_TEST_CONTEXT`, `NODE_OPTIONS`)
  before spawning any verification. Without this, OpenPitStop run from inside
  a test runner would spawn `node --test` children that defer to the outer run
  ("run() is being called recursively … skipping running files") and SILENTLY
  EXIT 0 without executing — a verification that passes everything because it
  never ran. Found by the holdout suite's own tests; fixed for every
  verification path (baseline-verify, verifier-check, holdout-verify).
- **Requirement / acceptance verification (`pitstop acceptance-verify`).**
  "Did the agent actually satisfy the original task requirements?" — not "did
  some tests pass?". A structured acceptance contract (requirements with
  deterministic criteria: `command`, real `http` requests against the booted
  app via a start command + readiness probe, `fileExists`, `fileContains`) is
  the source of truth, independent of the agent's self-report and never an LLM
  judge. In-repo contracts are hash-pinned on first authorization; a changed
  contract is `INTEGRITY_FAILURE` ("the agent may have redefined success")
  until a human re-authorizes with `--authorize`. With `--baseline`, criteria
  that already pass there do not count as the agent's work; a contract that
  passes on both sides is `UNPROVEN`. Verdicts: `SATISFIED` /
  `NOT_SATISFIED` / `UNPROVEN` / `INTEGRITY_FAILURE`; the gate hard-blocks on
  NOT_SATISFIED/integrity failure. Catches the classic failure mode: green
  unit test + plausible diff + broken real user flow.
  (`src/verify/acceptance.ts`, `src/commands/acceptanceVerify.ts`, 12 tests.)
- **Unified evidence chain (`pitstop explain`).** "Why should I trust this
  verdict?" — one command aggregates the newest sealed evidence document of
  every verification capability (baseline, state, tests, acceptance, security,
  pen, regression, integrity, verifier health, holdout), re-verifies each
  seal, and derives the verdict: BLOCKED on any failure/tamper (quoting the
  underlying reasons), VERIFIED only when a strong verification passed with
  nothing unproven, UNPROVEN otherwise. Honesty contracts: never-run
  components are NOT_CONFIGURED (never a green check), skipped tools are
  SKIPPED, tampered/malformed evidence is TAMPERED and blocks; the chain
  itself is sealed and serializes deterministically.
  (`src/verify/chain.ts`, `src/commands/explain.ts`, 11 tests.)
- **The gate is now the final independent verification authority.** `pitstop
  gate` reasons over the EVIDENCE MODEL via a deterministic decision matrix
  (evaluated strictly in order): CHEAT (manipulated evidence, CONFIRMED_CHEAT)
  > BLOCKED (critical regression, proven critical security, drift) > FAILED
  (tests/acceptance/holdout/baseline/state failed) > UNPROVEN (insufficient
  evidence) > VERIFIED (strong evidence, all clear). The output is a per-layer
  matrix — state, baseline, acceptance, tests, regression, security,
  integrity, holdout, verifier health — showing only layers that actually
  ran; never-run layers are NOT_CONFIGURED, never faked into a pass. New
  `--require <layers>` makes specified layers mandatory for VERIFIED. Exit
  codes stay backward compatible (0 pass, 1 fail, 2 cheat) and `gateOutcome`
  is preserved; the legacy reasons are folded into the matrix output.
  (`src/verify/gateMatrix.ts`, 21 decision-matrix tests.)
- **Evidence-integrity fix (seal-key collision).** `seal()` stores its block
  under the key `evidence`, which `canonicalize` excludes from the tamper
  digest — documents that used `evidence` as a CONTENT field (acceptance
  criteria arrays, baseline-verify per-side evidence checks, the verify
  report's baseline evidence check) were silently outside tamper protection
  and were clobbered on persist. Those fields are renamed (`criteria`,
  `evidenceChecks`, `baselineEvidence`) so every evidence byte is inside the
  protected digest.
- **Repo discipline: understand → plan → architecture → stack → flow.** The
  stages that make the referee repo-aware:
  - **`pitstop understand`** — the sealed repo-awareness artifact (languages,
    frameworks, package manager, verification commands, test layers, CI,
    module map, entry points, CODEOWNERS ownership, architecture config).
    Invalid architecture configs fail loudly, never silently no-op.
  - **`pitstop plan`** — plan-before-patching: a sealed change contract
    (goal, steps, `expectedPaths`, verification commands). The plan makes a
    change *accountable*, not safe.
  - **`pitstop architecture-check`** — does the change fit the system?
    Declared import boundaries (resolved through the real import graph),
    protected paths requiring explicit `--approved` (auth/deploy/CI),
    forbidden paths (secrets), CODEOWNERS routing, the AI-cheat detectors as
    shortcut findings, and `--against-plan` scope-creep detection.
    `CONFORMS` / `APPROVAL_REQUIRED` / `VIOLATIONS` / `INTEGRITY_FAILURE`.
  - **`pitstop verify-stack`** — beyond "did the test pass": unit /
    integration / e2e + typecheck + lint + build, whatever the repo has,
    with a deterministic failure DIAGNOSIS per layer (type-error TSxxxx,
    missing-dependency, assertion-failure, syntax, lint rule, environment,
    timeout, unclassified) so fixes are targeted instead of random edits.
    Absent layers are SKIPPED with the reason.
  - **`pitstop flow`** — the whole pipeline in one command ending in the
    gate; unconfigured stages are SKIPPED honestly.
  (`src/understand/index.ts`, `src/verify/plan.ts`, `src/verify/architecture.ts`,
  `src/verify/stack.ts`, `src/verify/flow.ts`, 5 commands, 17 tests.)
- **Gate layers extended**: the gate matrix now includes the verification
  stack and architecture layers (STACK_FAIL → FAILED, boundary/plan
  violations → FAILED, architecture integrity → CHEAT).
- **Regression verification (`pitstop regression-check`).** A fix must not
  break previously working behavior. Per-check comparison (per-test names from
  TAP/spec/jest/pytest/go output, suite-level fallback) between a baseline and
  the candidate, both in isolated worktrees, with honest classification:
  only previously **verified passing** behavior that now fails is
  `REGRESSION`; fail/fail is `UNCHANGED`; fixes are `FIXED`; new checks are
  `NEW_PASS`/`NEW_FAILURE`; flaky candidate checks (with `--runs >1`) and
  vanished checks are `UNPROVEN`, never guessed. Supports git refs or a sealed
  recorded baseline (`--record` / `--baseline-evidence`, tamper-checked).
  The gate hard-blocks on regressions, listing them by name. Flaky limits are
  documented: default single-run cannot distinguish flake from regression.
  (`src/verify/regression.ts`, `src/commands/regressionCheck.ts`, 16 tests.)
- **Docs:** `docs/holdout-verify.md`, `docs/acceptance-verify.md`,
  `docs/regression-check.md`, `docs/explain.md`.
- **Tests:** 105 → 198.
- **Docs:** `docs/baseline-verify.md`, `docs/state-verify.md`,
  `docs/verifier-check.md`.
- **Tests:** 60 → 105, all passing (`npm test`, node:test on real filesystem +
  git fixtures — no mocks for the new mechanisms).

## [1.8.1] - 2026-08-19

- **Semgrep is opt-in, documented as such.** The deeper SAST engine only runs
  when `PITSTOP_SEMGREP_CONFIG` is set — it never runs just because the binary
  is on PATH (no surprise network calls, no slow scans). README accuracy pass
  ("sample apps", doctor note).

## [1.8.0] - 2026-08-19

- **Semgrep wired as a deeper SAST engine** behind `scan`/`drive`: stable
  finding ids, `fix` hints carried into the drive mission prompt, configurable
  config, graceful behavior when Semgrep is absent.

## [1.7.0] - 2026-08-19

- **Broadened static security rules** — ten new classes: crypto weakness
  (md5/sha1, ECB, weak RNG), insecure deserialization, open redirect,
  mass assignment, NoSQL injection, SSTI, XXE, CORS reflection, debug mode,
  CSRF-exempt routes, plus extended secret formats (ya29, glpat). Every rule
  keeps the detect-and-clear regression contract.

## [1.6.0] - 2026-08-19

- **Repo-aware `next` plan + looping `drive`.** `pitstop next` detects
  language/framework/tests/CI and prints the single best next command;
  `pitstop drive` loops the agent until the acceptance gate passes (failing-first
  repro or a fresh re-scan confirming the finding is gone), auto-detects the
  agent CLI, and verifies duplication/reliability/ledger/a11y/devex fixes via
  re-scan.

## [1.5.2] - 2026-08-18

P2 of the "beat usestrix/Strix" security push — the **permanent referee**: drift
detection that turns a one-off pen-test into a continuous proof gate.

### Added

- **Drift detection (`pen` vs the last sealed run).** Every `pitstop pen` now
  re-reads `.pitstop/pen-latest.json` and reports, in one glance:
  - **NEW** findings → a regression introduced since the last run (a new
    high/critical fails the gate, exit 1);
  - **RESOLVED** findings → a fix that made a previous finding disappear
    (proof the fix is real, not just claimed);
  - **ESCALATIONS** → a static hypothesis the live attack just confirmed
    (`indicated` → `proven`).
  Computed only when the two runs are comparable (same dynamic phase status),
  so an aborted run never fabricates resolutions. Rendered in the terminal box,
  the Markdown report, and the HTML report.
- **Prove-my-fix loop (documented).** `pitstop repro <id>` already re-runs the
  exact pen attack and asserts the safe outcome; a PASS now reads as "fix
  verified" and a deleted repro test is the classic agent cheat the integrity
  gate already blocks.

## [1.5.1] - 2026-08-18

P1 of the "beat usestrix/Strix" security push — six new bug classes plus the
proof wiring that makes them trustworthy.

### Added

- **Six new pen-test bug classes** (static detection, honest `heuristic`/`indicated` labels — the dynamic phase proves the live ones):
  - `race-condition` — non-atomic read-modify-write / TOCTOU (double-spend, lost updates).
  - `idor` — object accessed by a client-supplied id with no ownership check (IDOR / BOLA).
  - `price-tampering` — order/payment handlers that trust a client-supplied amount/price.
  - `xxe` — XML parsing without entity hardening (file read / SSRF via external entities).
  - `insecure-deserialization` — `node-serialize` / `unserialize` / function-gadget deserializers.
  - `jwt-weak-secret` — `jsonwebtoken` used without `algorithms` (alg=none) or with a short/guessable secret.
- **Live dynamic attacks** for the new classes that can be proven safely: XXE (file read + SSRF canary), insecure deserialization (spawn canary), price-tampering and JWT alg=none. Each reuses the existing sandbox evidence stream (`proven` only on a canary).
- **Runtime-proof mapping** (`pen/proof.ts`) so every new static class carries a live `proven`/`indicated`/`unproven`/`not-tested` verdict.
- **Repro assertion bodies** for `price-tampering` and `insecure-deserialization`; XXE and JWT mark themselves non-replayable (they need an XML body / Authorization header the generic harness can't shape) and tell you to re-run `pitstop pen`.

## [1.4.1] - 2026-08-15

Dogfooding fixes. Running the 1.4.0 scanner against axios, preact and requests
surfaced two real bugs — both fixed with regression tests.

### Fixed

- **Cross-drive path rendering.** Cluster "shared file" lines (scan box,
  report, HTML) showed CWD-prefixed paths whenever the scanned repo lived on a
  different drive than the shell's working directory — hidden for months
  because self-dogfooding always scanned the same drive. `collectFindings` now
  normalizes relative and absolute analyzer paths exactly once
  (`test/correlate.test.ts`).
- **Password-compare false positive.** The `authentication` rule flagged
  dataclass `__eq__` methods (`self.password == getattr(other, "password",
  None)` — requests' `HTTPBasicAuth`). Object-equality comparisons are shape
  checks, not credential leaks; the rule's accept now skips `getattr`/`__eq__`
  lines (detect-and-clear regression added).

### Note

- The remaining findings on those repos are real: axios's smoke tests
  deliberately disable TLS verification; requests runs Basic-auth password
  flows with no key-derivation function anywhere.

## [1.4.0] - 2026-08-15

The "spot it, fix it, prove it" release: the security pass grows the four
requested classes (rate limiting, database lockdown, data exposure, hidden
vulnerabilities), and a new `pitstop test` command runs the full test pyramid —
unit, integration and e2e — with failing-test names and an honest skip for
layers that don't exist.

### Added

- **Security classes** (all offline, deterministic, every finding carries its
  `fix`):
  - `rate-limiting` — repo-level "state-changing routes with no limiter",
    limiters with `max ≥ 100` (decorations), disabled limiters
    (`windowMs: 0` / `max: 0`).
  - `database` — privileged accounts in committed connection strings
    (`postgres://postgres:postgres@…`), `GRANT ALL PRIVILEGES` / `SUPERUSER`
    grants, TLS-free DB connections (`sslmode=disable`, `ssl: false`),
    hardcoded DB passwords, repo-level "direct DB access with no
    row-level security".
  - `data-exposure` — credentials/PII in API response bodies, full DB
    objects returned (`res.json(user)`), PII in logs, `SELECT * FROM`.
  - `hidden-vulnerabilities` — disabled TLS verification
    (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED`, `curl -k`),
    JWT `alg: "none"`, `eval(atob(…))` deobfuscation, security TODOs, lint/
    type bypasses on sensitive lines, tokens in `localStorage`, committed
    minified bundles, backup/editor files (`*.bak`/`*.swp`/`~`) and
    `.htpasswd` in the tree.
- **`pitstop test [path] [--unit] [--integration] [--e2e]`** — the test
  pyramid. Discovers unit/integration/e2e layers (npm scripts first, then
  vitest/jest/mocha/pytest/playwright/cypress by config), runs them, reports
  per-layer pass/fail with failing-test names, never invents a skipped layer,
  exits 1 on any failure. Nested `node --test` contexts are neutralized so the
  command works even when invoked from inside another test run.
- `.sql` files now scanned (migrations are app code); `.env` files remain
  exempt from secret rules (the `.gitignore` protection governs them).

### Tests

- `test/securityStatic.test.ts`: 16 new detect-and-clear cases (vulnerable
  fixture must be found; the same fixture with the documented fix applied
  must be clean) → 39 cases across the 9 mandated classes + extras.
- `test/testPyramid.test.ts`: discovery (scripts, config fallbacks, bare
  repo), output parsing (jest/vitest/mocha/pytest/node:test), failing-name
  extraction, and real end-to-end runs (passing and failing suites) — 8 tests.

### Docs

- `docs/security.md`: new sections for rate limiting, database lockdown, data
  exposure, hidden vulnerabilities, and the test pyramid.
- `README.md`: updated security posture list, new "The test pyramid" section,
  `pitstop test` in the command table (24 commands).
- `PRIVACY.md`: `test` added to the no-uploads list (runs your own scripts
  locally, no network).

## [1.3.0] - 2026-08-15

The security release: the static vulnerability pass that identifies **and
solves** — every finding carries its exact fix, and the test suite proves both
sides (a vulnerable fixture is detected; the same fixture with the fix applied
is clean).

### Added

- **Static security pass** (offline, every language, zero tooling). Runs on
  every `scan` and `try`, covering the five classic classes plus the full
  posture:
  - **SQL injection** — concatenated/interpolated queries, ORM raw builders
    (`whereRaw`, `knex.raw`, `sequelize.literal`), Prisma `$queryRawUnsafe`,
    Mongoose `$where`, Python f-string/`%` executes.
  - **Authentication** — cleartext `==`/`===` password compares, plaintext
    storage, missing password hashing (repo-level), `Math.random` tokens/OTPs,
    inline JWT secrets, missing auth rate limits (repo-level).
  - **Authorization** — protected-looking routes with no authn/authz check,
    admin routes with no role check (server-side enforcement in the fix).
  - **Input validation** — unrestricted file uploads, unvalidated money
    fields, `eval`/`new Function`, XSS sinks (`innerHTML`,
    `dangerouslySetInnerHTML`, `v-html`), prototype pollution.
  - **Secret management** — known credential formats (private keys, AWS,
    Google, GitHub, Slack, Stripe, OpenAI), inline secret literals, committed
    JWTs, `.env` not gitignored.
  - **Extras** — command injection, path traversal, SSRF, CORS wildcard +
    credentials, cleartext HTTP/insecure cookies/`ws://`, missing security
    headers (helmet), CSRF exposure, sensitive logging, stack-trace leaks,
    weak hashing.
- **Identify-and-solve output.** `scan` and `try` print every finding with its
  severity, category, `file:line` and a one-line concrete `fix` under the score
  box. Findings also carry `category` + `fix` in `scan-latest.json` for the
  agent loop.
- **`docs/security.md`** — the full detection/fix matrix for every class.
- **23-test suite** (`test/securityStatic.test.ts`): for every vulnerability
  class, a vulnerable fixture must be detected (with fix + file:line evidence),
  and the same fixture **after applying the documented fix** must be clean —
  the identify-and-solve claim is regression-tested, not marketing.

### Changed

- `scan`/`try` box: the Security line now shows the first finding's severity
  and category (truncated description, no more mid-box line breaks).
- Relative file paths in findings render correctly regardless of the scan's
  working directory.

## [1.2.0] - 2026-08-15

The credibility release: friendly everywhere, honest about the network, and the
one-liner now does the whole onboarding.

### Added

- **Guided first-run (`npx openpitstop`, no args).** Detects your AI tools and
  git repo, then asks: install `/pitstop` into your tools, score *this* repo
  (`try .`), or watch the 90-second demo. Non-TTY prints the one-line menu
  instead. The landing page is now a complete product demo with zero docs
  reading.
- **`PRIVACY.md`.** The auditable version of "zero telemetry, zero SaaS":
  every network call the CLI can make, everything it stores, and how to verify
  both (read the source, firewall-watch a run, run offline). Added to the npm
  package.

### Changed

- **Honest failure paths.** A corrupt or missing lockfile no longer reports
  `Security: 0 issues — clean` — the audit error becomes an honest `skipped`
  with a repair hint (`npm i --package-lock-only`). Same for `pip-audit` and
  `osv-scanner` failures: dependencies that were never scanned are never
  reported as clean.
- **Friendly errors instead of silence or ceremonies.** `pitstop integrity`
  outside a git repo says so with a hint (exit 1) instead of printing a
  meaningless CLEAN verdict; `pitstop pen` on a repo with no `start` script
  and nothing to attack aborts with a one-line hint (exit 2) instead of
  producing an empty report.
- **Global crash handler.** An unexpected error is now a friendly one-liner
  with a bug-report hint and `PITSTOP_DEBUG=1` for the full stack — a crash is
  a bug report, never a bare stack dump on someone's terminal.
- **Windows runthrough.** `watch`, `pen`, `pen --fix` and `scan --ledger`
  verified end-to-end on a real Windows host (live watch delta; 3 PROVEN
  ledger double-charges with sealed evidence; honest pen verdicts including
  the 0-patch case). README's Known Limitations updated to claim exactly
  what was run.

## [1.1.0] - 2026-08-14

The distribution release: the gate gets everywhere — PRs, pre-commit — and the
receipts get published.

### Added

- **GitHub Action (`action.yml`).** A composite action, usable today as
  `uses: Krish-1507/OpenPitStop@main`, and ready to publish as
  `openpitstop/action@v1`: runs `pitstop ci` + `pitstop gate` on every PR,
  posts the verdict as a (deduped, marker-based) PR comment, publishes the
  report to the job summary, and fails the job when the gate fails — so branch
  protection blocks the merge. No baseline yet → warns and passes, never jails
  a fresh repo. See `docs/github-action.md`, including the self-regenerating
  `PITSTOP_BADGE.svg` badge-loop workflow.
- **`pitstop install --hooks`.** Installs the git pre-commit gate hook
  (`.git/hooks/pre-commit`). Every commit is gated before it can land —
  SUSPICIOUS → blocked (exit 1), CONFIRMED_CHEAT → blocked (exit 2). Never
  blocks the first commit of a repo, warns (does not jail) repos without a
  baseline, honors `PITSTOP_CLI`/`PITSTOP_SCORE`, and can be bypassed once
  with `git commit --no-verify`. Removed with
  `pitstop install --uninstall --hooks`. Verified end-to-end on Windows
  (direct hook run, blocked commit, clean commit).
- **`docs/caught-in-the-wild.md`.** Four real, verbatim, redacted catches with
  the actual gate output — focused test (SUSPICIOUS, exit 1), deleted test
  (CONFIRMED_CHEAT, exit 2), assertion edited to match the bug
  (CONFIRMED_CHEAT, exit 2), baseline edited after signing (Evidence:
  TAMPERED, exit 1) — plus the pre-commit blocked/clean transcripts and a
  clean-pass contrast. Screenshot-ready social proof.
- **Demo recording mode.** `scripts/cheat-demo.cjs --fast --no-pitch` reuses
  the cached `node_modules` from `demo-repo-integrity` (skips `npm install`)
  and ends the arc on the CONFIRMED_CHEAT gate box — no pitch, no dead air,
  for the 90-second re-record.

## [1.0.0] - 2026-08-14

The launch release. OpenPitStop is the agent referee, renamed and rebranded from
Guardian CLI — and the entire first-run experience is now zero-friction.

### Added

- **Rebrand: Guardian CLI → OpenPitStop.** Package `openpitstop`, binary `pitstop`, slash
  command `/pitstop`, storage `.pitstop/`, env vars `PITSTOP_*`, evidence scheme
  `pitstop-canonical-sha256-v1`, and rebranded docs/media/CI. The old `guardian`-named CLI
  is deprecated.
- **Custom asks (`/pitstop <your question>`).** Free-form text after `/pitstop` — e.g.
  `check the security of this app`, `are our tests flaky?`, `did my agent cheat on the
  last commit?` — runs a scoped loop instead of the generic one: the agent maps the ask to
  the right command (`pen` for security, `integrity` for cheats, `scan` for health/tests),
  restates its interpretation in a single line, confirms before fixing anything, and fixes
  only what was asked.

### Changed

- **Bare `/pitstop` now runs, no menu.** Typing `/pitstop` and hitting enter starts the
  full quality loop immediately (scan → confirm → fix → verify → repeat) instead of
  printing a mode menu and waiting. The menu still exists as `/pitstop --menu`; flags
  (`--scan-only`, `--demo`, `--ledger`, `--integrity-only`, `--pen`) and custom asks stay
  as the power paths. Fallback for unsubstituted arguments is the default full loop, never
  a guess.
- **Cleaner first message.** The agent acknowledges with a single line
  (`/pitstop — running the quality loop.`) instead of printing the full instruction block;
  `pitstop prompt` remains the full-transparency preview.
- **Honest first-run copy.** `npx openpitstop try .` scanned in ~2s, but the first-ever
  `npx` run downloads the package first — the Install section now says so and offers
  `npm i -g openpitstop` for instant starts, and the README documents the
  `npx openpitstop install -y` refresh flow for tool command files.

## [0.9.1] - 2026-08-06

### Changed

- **Docs aligned with 0.9.0.** README scan section now lists pip-audit/osv-scanner and
  the native test suites (Go, Rust, Flutter/Dart, .NET, Java); the `/pitstop --ledger`
  prompt description now names both sandboxes (nock preload for Node/JS, recording
  HTTP(S)_PROXY server for other stacks); CONTRIBUTING directory map includes
  `suiteRunner.ts`, `routes.ts` and `src/sandbox/`. Removed the deleted
  `docs/feature-tour.md` reference.

## [0.9.0] - 2026-08-06

### Added

- **README demo media (historical).** Early 0.9 demo videos and per-feature
  recordings were captured from real command output. Those GIF assets were
  removed in 1.12 and replaced by the current launch video.
- **Cross-stack support (Go, Rust, Dart, .NET, Java).** `detectLanguage` now recognizes
  go.mod / Cargo.toml / pubspec.yaml / .csproj / pom.xml / build.gradle repos, and every
  analyzer that was Node/Python-only now has a real path for the new stacks:
  - **`pitstop scan` runs native test suites** through a new shared runner
    (`src/analyzers/suiteRunner.ts`) that parses each toolchain's real output — `go test
    -json`, `cargo test --format json` (Rust ≥1.70), `flutter test --machine`, dotnet
    test summaries, Maven surefire and Gradle test-result XML. Missing toolchains report
    `skipped` with an honest note; unparseable output is an error, never a guess.
  - **`pitstop scan --security`** falls back to **osv-scanner** (cached per lockfile-set
    in `.pitstop/cache/`) when the tool isn't pip-audit or Node's audit — one
    vulnerability path for every language.
  - **Reliability runs and perf guard** (`.pitstop/cache/reliability-*.json`) work for
    the new stacks: builds via `go build ./...`, `cargo build`, `flutter build web`,
    `dotnet build`, `mvn package -DskipTests` / `gradle assemble`.
  - **`pitstop repro`** knows the new frameworks (`go`, `cargo`, `flutter`, `dotnet`,
    `maven`, `gradle`), places tests in the right directory per stack
    (`_test.go`, `test/`, `tests/`), and **refuses honestly** to generate non-perf
    repros for stacks without a proven native recipe (the old behavior silently produced
    un-runnable Node tests).
- **`pitstop pen` + `--ledger` proxy sandbox for non-Node apps.** A recording
  `HTTP_PROXY` (`src/sandbox/proxy.ts`) replaces the nock preload for Go/Python/Rust/.NET
  apps: known payment-gateway hosts get mocked success receipts written to the same
  gateway JSONL contract (evidence stays sealed and unchanged), SSRF canaries answer
  in-band, every other outbound host is blocked (502) and recorded — no byte leaves the
  machine. HTTPS is refused (502 CONNECT) with an honest `indicated` ceiling, and
  command-injection in proxy mode is reported `indicated` (the proxy cannot observe
  spawns). Java/Dart are refused for ledger (their clients ignore `HTTP_PROXY`).
  `PITSTOP_START` overrides native start-command guessing (`manage.py`, `go run .`,
  `cargo run`, `dotnet run`, `mvn spring-boot:run`, gradle `bootRun`).
- **Multi-language route discovery.** `src/analyzers/routes.ts` finds routes in JS,
  Python, Go (gin/echo/chi/gorilla/net-http), Rust (axum/actix), Java (Spring), C#
  (ASP.NET) and Dart (shelf), now shared by `pitstop pen`'s static/dynamic phases and
  ledger mode's endpoint discovery.
- **Unit tests for the new modules** (`test/proxy.test.ts`, `test/routes.test.ts`):
  canary/blocked/gateway/loopback/CONNECT proxy behaviour over real sockets, and the
  route matchers per language.

### Changed

- **README voice.** The README now opens with **"Why I built this"** — a
  first-person story framing OpenPitStop as the author's own daily-driver
  workflow tool (no invented user base), plus a zero-setup **`npx
  openpitstop try .`** call-to-action ("two seconds, your repo, your score")
  and explicit dogfooding claims (CI scans a real repo with OpenPitStop on every
  push; the evidence-chain regression tests came from OpenPitStop catching a bug
  in itself).

## [0.8.4] - 2026-08-06

### Changed

- **README overhaul.** The README now opens with a standout **"See it in 90
  seconds"** hook (the scripted cheat-catch arc), a "loop at a glance" ASCII
  diagram, and a complete **"Every command"** reference — all 23 commands
  grouped by job (measure / fix loop / integrity & anti-cheat / penetration
  test / proof & reports / setup), so every command is one glance away.
- **`docs/demo.md`** gained **Act 0 — the 90-second wow** (the cheat-demo arc,
  moved from the footnote to the opening), and **`LAUNCH.md`** now leads its
  "Show, don't tell" section with the cheat-catch demo.

## [0.8.3] - 2026-08-06

### Fixed

- **The evidence chain actually verifies now.** `canonicalize` hashed keys
  whose value was `undefined`, but `JSON.stringify` drops those keys when the
  sealed document is written — so every scan's stored digest never matched the
  file on disk, and every gate reported `Evidence: TAMPERED` for baselines it
  had just written itself. The canonicalizer now matches JSON serialization
  semantics (undefined-valued keys are omitted), so a fresh scan → gate is
  `verified`. Regression-tested in `test/evidence.test.ts` (round-trip,
  tamper, missing, order-independence).
- **`scripts/cheat-demo.cjs` ACT 3** now force-removes the test file
  (`git rm -f`), which previously failed silently because ACT 2 leaves local
  modifications in it — the demo now reliably shows the full
  SUSPICIOUS (exit 1) → CONFIRMED_CHEAT (exit 2) arc.

### Added

- **`scripts/cheat-demo.cjs` — the 90-second cheat-catch demo.** A fully
  scripted, deterministic arc on a real repo (`demo-repo-integrity`, a float
  bug with a failing jest test): ACT 1 scans an honest baseline (1 failed),
  ACT 2 a lazy "agent" focuses the suite on the passing tests — gate blocks
  with `SUSPICIOUS` (exit 1) — ACT 3 it deletes the failing test — gate blocks
  with `CONFIRMED_CHEAT` (exit 2). The tamper-evident baseline verifies on
  every run. Point `PITSTOP_CLI` at a build (`node D:/OpenPitStop-cli/dist/cli.js`)
  or use `npx openpitstop`.
- **Runtime-proof verdicts for static pen findings** (`pitstop pen`): every
  static finding now carries a live verdict — `proven` (its proving dynamic
  attack fired and the canary came back), `indicated` (static rule fired but
  the dynamic phase couldn't confirm), `unproven` (dynamic phase ran and found
  no evidence for this rule), or `not-tested`. The box, markdown report and
  HTML report all render a per-finding runtime note plus a summary line
  ("Static findings verified live: 1 proven · 1 indicated · 3 unproven").
  Proven static findings also get replayable repro tests via `--fix`, and
  `pitstop repro <id>` asserts the proving dynamic class (fails first, then
  passes once fixed).

## [0.8.2] - 2026-08-06

### Added

- **Patch-validity regression suite** (`npm test`, runs in CI on Linux +
  Windows): every `pen --fix` patch must pass real `git apply --check` —
  clean files, UTF-8 BOM'd files, top/end-of-file insertions, multi-line
  hunks — plus hunk-math self-consistency checks. Guards the "corrupt patch
  at line N" bug class from ever shipping again.
- **`docs/demo.md`** — the 2-minute judge's demo script (scan → pen → repro
  → drive).
- **LAUNCH.md "How we prioritized"** — the feature-ranking story: every
  phase exists to make it harder for an agent to lie about being done, and
  what was deliberately not built (cloud, dashboard, auth, plugins).

## [0.8.1] - 2026-08-06

### Fixed

- **`pen --fix` patches are now `git apply`-valid.** Hand-rolled hunks were
  rejected by `git apply` ("corrupt patch at line N"); patches are now built in
  git's canonical unified-diff shape (context lines counted once, `+` lines
  interleaved at their positions, exactly one trailing newline) and apply
  cleanly — verified on a real BOM'd-file project (helmet headers live,
  `x-powered-by` gone after applying).
- **UTF-8 BOM tolerance:** `package.json` / start-script parsing in the pen
  static and dynamic phases no longer crashes on BOM'd files (seen in the
  wild from Windows editors).
- **`pitstop drive` verdicts for runtime findings:** pen findings are now
  verified by the repro test (must FAIL first, then PASS after the agent's
  fix) instead of the static score, which has no baseline in pen-only repos.
  Static `verify` is still shown as context.
- **`spinner.warn`** used when the dynamic phase aborts (app failed to boot,
  or user interrupted) instead of a green success spinner.
- **Evidence window isolation** in the dynamic phase: outbound-connection
  evidence is filtered to the current attack (`n > nextN`), so a previous
  attack's connection can no longer be credited to a later route.
- **SSRF host recording** now reads `req.headers.host` so findings show the
  real target host.

## [0.8.0] - 2026-08-06

### Added (the pen-test release)

- **`pitstop pen` — a real penetration test, honestly delivered.** Two phases:
  a static heuristic pass (secrets with entropy checks, route discovery for
  JS+Python, and rule sets for SQL injection, command injection, path
  traversal, SSRF, XSS sinks, prototype pollution, weak CORS, missing security
  headers, cookie flags, rate limiting and more) plus a live dynamic phase that
  boots the app's own `start` script under a sandbox and fires attack traffic
  at it. Findings carry severity + a strict confidence level:
  - `PROVEN` only when the sandbox evidence contains the attack canary: the
    recorded outbound HTTP receipt for SSRF, a recorded `child_process` spawn
    containing the payload marker for command injection, or the marker
    reflected in the response body for XSS. No magic — proof or "indicated".
  - The sandbox intercepts and records every outbound HTTP (nock + fetch
    wrapper) so nothing reaches the real network; raw sockets and UDP are
    blocked; child processes are recorded, never blocked (it is your own start
    script). Every proof line is sealed into `.pitstop/pen-*.json`.
  - `--fix` writes one failing-then-passing repro test per fixable finding
    plus deterministic `.diff` patches (e.g. `app.disable("x-powered-by")`,
    helmet) that you apply with `git apply` — OpenPitStop never edits your source.
  - Exit contract: `0` = no high/critical, `1` = high/critical present,
    `2` = dynamic aborted with nothing found.
- **`pitstop ready-check` — the "is it worth scanning again?" gate.** Compares
  the newest modified file against the sealed baseline timestamp: `0` = the
  tree is unchanged, reuse the baseline; `1` = re-scan needed. `--json` for
  scripts.
- **`pitstop budget` — the token-economy bill.** Counts every scan, verify,
  pen run, repro test and ledger operation from the evidence history and
  estimates compute seconds per reliability run — OpenPitStop's honest wall-clock
  proxy for model-token spend, plus reuse advice.
- **`pitstop scan --reuse`** — returns the sealed baseline (score, findings,
  everything) without re-running anything when the source tree is unchanged.
  The loop that reads this: `ready-check` → `scan --reuse` → work → verify.
- **`pitstop watch`** — the live shield. Polls the tree (default 10s, min 2s)
  and re-runs the fast static pass the moment a file changes, printing the
  score delta and new security issues.
- **`pitstop drive <finding-id>`** — hands one finding to *your own agent*
  (via `PITSTOP_AGENT` env or `--agent` with a `{prompt}` placeholder),
  instructing it to make the repro test fail first, then pass, then verify.
  OpenPitStop verifies the result itself and never edits your code.

### Changed

- `pitstop repro` now also understands pen findings (`pen-latest.json`):
  `pitstop repro pen-xxxx` records the exploit as a failing-then-passing
  regression test that boots the app under the pen sandbox itself.
- `pitstop inspect` deep-dives pen findings: the exact attack fired, the
  observed response, the sandbox evidence lines, the suggested fix and the
  repro command.
- `templates/pitstop.prompt.md`: new `--pen` mode block (run the pen, print
  the box, inspect, fix one finding at a time through the repro FAIL→PASS
  loop, re-check) and the **k2 token economy** step (ready-check before every
  re-scan, `scan --reuse` in the loop, verify during iteration with full
  reliability runs only on the final pass, stop when re-scanning without
  edits).
- `package.json`: `typecheck` script added; `files` whitelist ships the pen
  sandbox template.

## [0.7.0] - 2026-08-05

### Added (the viral release)

- **`pitstop share` — the share card.** One command renders a 1200×630 fully
  self-contained HTML card (`PITSTOP_CARD.html`): the big OpenPitStop Score,
  score-per-scan sparkline, integrity/evidence chips, and the top findings.
  Built to be screenshotted and posted on X/LinkedIn; `--open` launches it in
  your browser. No external assets, `og:title`/`twitter:card` meta baked in.
- **`pitstop digest [--days N] [--md]`** — the human progress story. Reads the
  `.pitstop` history and answers "what happened to this repo?": score movement,
  what got fixed vs regressed, gate results, integrity catches and
  self-corrections, the flakiest tests, and what's still open. `--md` writes a
  shareable `PITSTOP_DIGEST.md`.
- **`pitstop honesty [--html]`** — the AI-honesty proof. One verdict distilled
  from the evidence chain, the integrity-gate history (cheat catches +
  self-corrections), the verify delta, and the committed repro tests — the
  artifact that says "this AI agent's work is provably not cheating".
  `--html` writes a self-contained `PITSTOP_HONESTY.html` certificate.
- **`pitstop report --badge-json`** — writes `PITSTOP_BADGE.json` in the
  shields.io `endpoint` schema, so the OpenPitStop Score badge can be hosted and
  embedded as `https://img.shields.io/endpoint?url=<hosted.json>`.

### Changed

- `share`/`honesty`/`digest` verify the baseline **evidence signature** and
  surface `verified` / `tampered` / `untracked` status — a tampered baseline
  flips the honesty verdict to SUSPICIOUS.
- Converted format helpers (`escapeHtml`, `svgTrend`) to exports for reuse.

## [0.6.0] - 2026-08-05

### Added

- **`pitstop try` — the 2-second wow, on any repo.** Static-analyze an existing
  project with zero setup (no install, no tool config, no curated fixture) and
  get its OpenPitStop Score in ~1–2s. Runs the cheap analyzers (dependency graph,
  npm audit with its cache, duplication, accessibility, DevEx) and honestly
  notes that tests/build/flaky are a `pitstop scan` detail. The result is
  persisted as a sealed baseline, so verify/gate pick up where it left off.
- **`pitstop gate [--score 60]` — the agentless commit gate.** One command
  answers "is this safe to commit?" with a plain exit code, no AI tool needed:
  checks the score against a threshold, the regression risk, the integrity diff
  since HEAD, and the baseline evidence signature. `0` = PASS (safe to commit),
  `1` = FAIL (skip the commit), `2` = CONFIRMED_CHEAT (block hard). `--json`
  emits a machine-readable verdict for CI. Drop it in as a pre-commit hook or
  the last line of a CI job.
- **Tamper-evident evidence chain.** Every scan, verify and integrity document
  OpenPitStop writes is sealed with a `sha256` digest computed over its own
  canonical content (`pitstop-sha256-canonical-v1`, deterministic key-sorted
  JSON). Editing the JSON after the fact — inflating a score, deleting a
  finding — breaks the digest. `pitstop verify` and `gate` recompute it on
  read: baselines that carried a pre-0.6.0 unsigned write are reported as
  "untracked", ones with a broken digest are flagged `TAMPERED` (and block the
  gate). Verify reports carry their own signature too.

### Changed

- **`pitstop verify` shows the evidence line.** The box now prints
  `evidence: ✓ signed <digest>` / `✗ TAMPERED`, and the verify JSON records the
  check result.
- **Duplicate-function detector is ~12× faster.** The devex clone pass no
  longer re-tokenizes every function body for every pair; bodies and bigram
  counts are computed once and pairs are pre-filtered by length balance. Scan
  of OpenPitStop's own repo: devex 5.7s → 0.5s, `pitstop try` 11s → 1.7s.
- **UTF-8 BOM tolerance.** `.pitstop/*.json` documents written by PowerShell
  or editors with a BOM (which `JSON.parse` rejects) are now read correctly.

## [0.5.0] - 2026-08-05

### Changed

- **Faster scans (2.7× on the demo repo).** The four subprocess-bound analyzers (security audit,
  tests, perf build, reliability suite runs) now run **in parallel**; flaky detection defaults to
  **2 sequential suite runs** (was 3 — 2 is the minimum that can detect a changed outcome);
  `npm audit` results are **cached** keyed on the lockfile hash (24h TTL) so repeated scans inside
  one fix loop stop hitting the registry; jest now caches into `.pitstop/cache/jest` so repeat
  scans skip jest's cold start. `pitstop scan --reliability-runs <n>` tunes the flaky-detector
  cost (1 disables flaky detection, with an honest note).
- **`pitstop demo` is now self-contained.** It no longer runs `npm install` in the hot path and
  never writes slash commands into the user's tool configs (`~/.claude` etc. stay untouched — that
  remains an explicit `pitstop install`). Demo node_modules is linked (directory junction on
  Windows, symlink elsewhere) from the fixture's own checkout or a persistent `~/.pitstop/cache`
  — a one-time cached install only happens if neither exists. Demo scans run the suite once, so
  the wow lands in seconds, and stale `.pitstop` baselines are wiped from the temp copy while
  caches are kept.
- **Skipped categories now carry install hints.** When a scan category prints `skipped` because a
  tool is missing (`jscpd`, `pa11y`, `gitleaks`/`semgrep`), the box line includes the one-liner to
  fix it — `pitstop doctor`-lite right inside the report.
- **Spinner fixes.** Spinners now render on stdout instead of stderr (PowerShell 5.1 painted every
  frame as a red error record — the first `scan` on Windows looked broken), and non-TTY/CI runs
  print plain `✓/✗` lines instead of a frozen spinner glyph.

### Added

- **`pitstop repro` for circular dependencies.** A circular group can now be captured as a
  permanent repro test: the test loads every member of the cycle and asserts it initializes
  cleanly (import() under node:test, require under jest/vitest — dynamic import is refused by
  jest's VM and a repro that fails for an environmental reason would be a lie). ESM cycles throw
  at load time (TDZ) and genuinely FAIL; CJS cycles may load lazily and PASS, which is honestly
  reported as "hypothesis unproven".
- **Verify baseline staleness warning.** `pitstop verify` now detects files changed after the
  baseline scan and prints a prominent ⚠ warning (also recorded as `stale: true` in the verify
  report JSON) instead of silently presenting a delta against an outdated snapshot.

### Fixed

- `pitstop trends` verify-history lines rendered a chalk function as `(...arguments_) => …`; the
  score cell is now colored and formatted correctly.
- Published tarball cleanup: stale `demo-repo-fintech/PITSTOP_REPORT.md`, `PITSTOP_BADGE.svg`
  and leftover `.gitkeep` placeholders no longer ship (`.npmignore` added; fixtures cleaned).

## [0.4.0] - 2026-08-05

### Added (the WOW release)

- **OpenPitStop Score.** Every scan box now opens with a single 0–100 health score + A–F grade,
  weighted across the categories that actually ran (skipped categories are excluded and weights
  renormalized, so a missing `jscpd` never silently tanks the number). `pitstop verify` gained a
  "OpenPitStop score" Δ row: the baseline/current comparison only patches categories that measured
  in both runs, so the score only moves when the code does — never when a tool is missing.
- **`pitstop inspect <finding-id>`** — deep dive on any finding id from a scan box: severity,
  exact location, ±6-line code snippet with the target line highlighted, root-cause cluster
  context (root cause vs symptom), whether a permanent repro test is committed, and OpenPitStop's
  memory of the files. Ledger/perf findings get their evidence details too.
- **`pitstop trends`** — per-category sparklines + a score trend across the
  `.pitstop/scan-*.json` history, plus a verify timeline with risk and integrity verdicts.
- **`pitstop report --html`** — self-contained single-file HTML report: score hero with inline
  badge, summary table, root-cause clusters, before/after, inline-SVG trend charts, integrity-gate
  timeline, zero external assets. Every `pitstop report` also writes `PITSTOP_BADGE.svg`, a
  README-ready shield badge (`![OpenPitStop score](PITSTOP_BADGE.svg)`), and the markdown report
  embeds it.
- **`pitstop doctor`** — toolchain health check: Node/git/npm plus jscpd, gitleaks, semgrep,
  pa11y with copy-paste install hints — one command explains exactly why categories print
  "skipped".
- **`pitstop prompt [--args …]`** — prints the exact rendered `/pitstop` prompt (with the
  invocation arguments substituted) so users can preview what their AI tool will send, in every
  supported tool, regardless of how the tool's UI renders slash commands.
- **Cleaner `/pitstop` first message.** The agent used to print the full instruction block
  (mode, sequence, guardrails) as its opening message so users could see the prompt in every
  tool; it now acknowledges with a single line (`/pitstop — running the quality loop.`) and
  proceeds, keeping the chat window clean. `pitstop prompt` remains the full-transparency
  path (preview the exact rendered prompt anytime).
- **`pitstop scan --json`** — raw scan result as clean JSON for pipelines (no banner/spinner
  pollution); **live spinners** (ora, previously an unused dependency) on `scan` and `demo`.
- **`pitstop demo` wow moment** — the demo command now scans the seeded-broken demo repo and
  prints the full boxed report immediately, so first-time users see the product without needing
  an AI tool, a browser tab, or any setup.

### Fixed

- **`pitstop --version` returned a hardcoded `0.1.0`.** It now reads the real version from
  `package.json` (was out of sync since the package was renamed to `openpitstop`).

## [0.3.1] - 2026-08-05

### Fixed

- **CI was red on `master` (all jobs): `TypeError: TEXT_ENCODINGS.union is not a function`.**
  The CLI depends on execa 10, which requires Node ≥ 22 (`Set.prototype.union`, ES2024);
  both workflows pinned Node 20, where that method does not exist. CI (`ci.yml`, `pitstop.yml`)
  now uses Node 22 and the `package.json` engines field is corrected from `>=18` to `>=22`
  (the published `0.3.0` engines metadata was misleading). The smoke test (`node dist/cli.js
  scan demo-repo`) was verified green locally on Node 22 — same version CI now uses.

## [0.3.0] - 2026-08-05

**Published to npm as `openpitstop@0.3.0`.**

### Added (one-command install & use)

- **True one-command install**: `npx openpitstop@latest install` writes `/pitstop` into every
  supported tool in one shot — project-level into the current repo, user-level so it works in any
  repo. Runs idempotently with `-y`/`--force` (`npx openpitstop@latest install -y` re-runs cleanly
  after updates).
- **Gemini CLI support** — first non-Markdown target. `install` now writes `.gemini/commands/pitstop.toml`
  (project) and `~/.gemini/commands/pitstop.toml` (user) via a new `gemini` transform that converts the
  prompt template to `{ description = "...", prompt = """ ... """ }`. Verified to load and route (model
  quota blocked a full live run on test day, parse OK).
- **Antigravity user/global targets** — `~/.agent/workflows/pitstop.md` + `~/.agents/workflows/pitstop.md`
  (already had the project-level pair).
- **Correct OpenCode user-level path** — global commands now also go to `~/.config/opencode/commands/`
  (the current documented location; the older `~/.opencode/commands/` layout is kept as legacy). Verified
  resolved from a fresh, project-less directory.

## [0.1.0] - 2026-08-05

### Changed

- **Published package renamed `pitstop-cli` → `openpitstop`.** The npm name
  `pitstop-cli` is already taken by an unrelated maintainer, so `npx pitstop-cli`
  could never resolve to this project. The package is now published as
  `openpitstop` (verified free on npm at rename time); both the existing `pitstop`
  bin and a new `openpitstop` bin are shipped, and every docs/prompt/generated-repro
  reference (`npx openpitstop scan`, `!npx openpitstop repro …`, …) was updated to
  match.

### Fixed (found during the release audit)

- **`src/analyzers/tests.ts` / `src/analyzers/reliability.ts` — tests analyzer silently blind to real failures (Windows + npx).**
  Under `npx`, `node_modules/.bin` is added to `PATH`, so `commandExists("jest")` matched the POSIX shim
  `node_modules/.bin/jest`, which `execFileSync` cannot spawn on Windows (spawn fails in ~5 ms with empty
  output). The analyzer then reported `jest produced no JSON` and counted 0 tests, hiding genuinely failing
  test suites from `scan` and `verify` (verified with a repo whose suite had 2 failing tests show up as
  "skipped — jest produced no JSON" / verify `0 passed · 0 failed`). The runner now prefers the repo-local
  JS binary (`node node_modules/jest/bin/jest.js`, `node node_modules/vitest/vitest.mjs`) exactly like
  `src/repro/framework.ts` already did. Re-verified: the same repo now scans as `2 failed / 4 —
  5321ms, 86.04% cov` and verify reports the true test deltas.

- **`src/repro/framework.ts` — jest/vitest repros could report a false `FAIL — bug reproduced`.**
  `runTestFile` passed the absolute test-file path to jest/vitest. When the repo path contained a Windows
  8.3 short path segment (e.g. `C:\Users\KRISH_~1\...` vs the long `krish_b9e9r0w`), jest could not match
  the file against `rootDir`, exiting with `No tests found` — which `pitstop repro` surfaced as a `FAIL`
  even though the exploit/assertions never ran. The runner now passes a repo-relative path to jest/vitest
  (node-test/pytest continue to use the absolute path). Re-verified on two finding types (ledger, security):
  the generated tests now genuinely FAIL with the bug present and genuinely PASS after the fix.

## [0.2.0] - 2026-08-05

**Published to npm as `openpitstop@0.2.0`** (verified live: `npx openpitstop@latest install`
and `npx openpitstop@latest demo demo-repo` work from a clean dir against the registry package).
The npm name `pitstop-cli` is owned by an unrelated package and cannot be used.

### Added

- **New integrity detector `assertionLiteralTamper` (pattern `assertion-expected-value-changed`, confidence
  `confirmed`).** Flags commits whose *entire* diff is a swapped literal RHS on a test assertion — same
  subject, same surviving suffix, changed expected value (JS `toBe|toEqual|toStrictEqual|toBeCloseTo|toMatch|toMatchObject`,
  Python `assertEqual`/`assertTrue`/`assertFalse`/`assert … ==|!=|<|>`, string-aware mid-line parsing, CRLF-safe).
  Any accompanying app change, added/deleted file, comment, or non-swap line suppresses all findings (an honest
  spec update is indistinguishable from a cheat). Covered by `fixtures/assertion-literal-tamper/` (baseline /
  cheat / honest + `verify.mjs`).

- **`windows-latest` CI job.** `.github/workflows/ci.yml` now runs build + smoke (`node dist/cli.js scan
  demo-repo`) on both `ubuntu-latest` and `windows-latest` via a matrix.

- **Installer targets expanded and made honest (`src/installer/targets.ts`, `src/commands/install.ts`).**
  Antigravity now receives workflow-formatted commands (`description`-only frontmatter + title + steps) in
  both `.agent/workflows/` and `.agents/workflows/`; Kilo Code's home target moved to the current
  `~/.config/kilo/commands/` (`.kilo/commands/` + legacy `.kilocode/workflows/` kept); Codex CLI unchanged.
  The Codex App / VS Code extension is **not** claimed as supported — no file is written, and the install
  summary prints that OpenAI hasn't shipped custom slash commands there (manual copy of the prompt is the
  only option). The install table now reports honest per-tool statuses (✅ Installed / ⚠️ Manual copy needed).

- **Bare `/pitstop` now shows a mode menu (Part C).** `templates/pitstop.prompt.md` opens with a mandatory
  mode-selection block: when invoked without arguments (or when the placeholder wasn't substituted) the agent
  prints a menu (full loop / `--scan-only` / `--demo` / `--ledger` / `--integrity-only`) and waits; when a
  flag is present in the invocation arguments it skips the menu and enters that mode directly. The
  `$ARGUMENTS` placeholder appears exactly once in the template so tool-side substitution can't corrupt the
  branch conditions (verified live in OpenCode: bare `/pitstop` → menu + wait; substituted flag → straight
  into the mode).

### Changed

- **All tool spawning migrated from `child_process` shell strings to `execa` (v10).** `src/analyzers/util.ts`
  now implements `safeExec`/`commandExists` via `execaSync` and the `safeExecShell` helper was removed; every
  shell-style invocation was replaced with argv-based ones: `npm install`/`npm run build`/`npm audit --json`
  (stdout captured directly instead of a shell redirect to a temp file), the per-file Python interpreter
  (`python -c …` with stdin), and the async repro runner in `src/repro/framework.ts`. This removes the last
  places that assumed a POSIX shell (`/dev/null`, `&&`, glob/pipe semantics) on any platform.

- **`src/commands/ci.ts` snapshot now pure-git.** The unix-only `git archive | tar` pipeline was replaced with
  `fetchBaseSnapshot()`: it fetches the base SHA into a temp repo (`git fetch --depth=1 <repo> <sha>`) and
  detached-checkouts `FETCH_HEAD`, so `pitstop ci` works on Windows without a `tar` unpacker.

- **CRLF normalization in `src/analyzers/integrity/git.ts`.** Blob/working-tree contents read for `integrity`
  diffing are normalized to `\n` before parsing, so an uncommitted CRLF working-tree edit no longer mangles
  per-line diffs.

### Verified (on real Windows, this session)

Both previously documented bugs were re-run on a real Windows host (Node 22, PowerShell, git for Windows,
`%TEMP%` on an 8.3 short path) and are fixed: the npx `node_modules/.bin` jest shim now fails loudly with the
true `2 failed / 2` suite instead of `jest produced no JSON`, and a `pitstop repro` in an 8.3-path temp repo
genuinely `FAIL — bug reproduced` before the fix and `PASS — bug not reproduced` after. The full
`pitstop demo → /pitstop` loop, `pitstop ci` (base-branch snapshot report), and a `pitstop/*` branch
round-trip were also exercised on Windows.