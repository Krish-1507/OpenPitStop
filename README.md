<p align="center">
  <img src="docs/media/pitstop-logo.png" alt="OpenPitStop" width="380">
</p>

# OpenPitStop

**OpenPitStop gives your AI coding CLI a repo-aware engineering workflow: understand, plan, check architecture, test security, and verify.**
**Use it to turn fast code generation into reviewable changes, with regression evidence, explicit boundaries, and local checks that use zero model credits.**

[![npm version](https://img.shields.io/npm/v/openpitstop)](https://www.npmjs.com/package/openpitstop)
[![CI](https://github.com/Krish-1507/OpenPitStop/actions/workflows/ci.yml/badge.svg)](https://github.com/Krish-1507/OpenPitStop/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Working code can still be wrong for the system. A change can pass a test while bypassing
authentication, crossing a module boundary, weakening an assertion, or breaking a real user
flow. PitStop makes those questions part of a repeatable workflow, with inspectable evidence
and explicit `UNPROVEN` results when the checks cannot establish an answer.

**Local CLI · Bring your own coding agent · No PitStop account · No telemetry · Apache-2.0**

> **Project status:** OpenPitStop is young and maintained by one contributor. The demo below is an onboarding aid, not field evidence. Read the [reality check](#reality-check) before adopting it for a production gate.

<p align="center">
  <a href="https://github.com/Krish-1507/OpenPitStop/raw/main/Launch%20Video.mp4">
    <img src="docs/media/launch-poster.jpg" alt="Watch the OpenPitStop launch video" width="880">
  </a>
</p>

<p align="center"><strong><a href="https://github.com/Krish-1507/OpenPitStop/raw/main/Launch%20Video.mp4">▶ Watch the 90-second launch video</a></strong></p>

## Start in 60 seconds

Requires **Node.js 22+** and npm. Git is needed for change comparison and isolated worktrees.

```bash
npm install -g openpitstop
cd my-project
pitstop
```

Bare `pitstop` is the guided entry point. It detects the project and the coding agents that
are actually installed or configured, shows the project type, package manager, Git state,
languages and frameworks, then offers:

- a scoped coding-agent integration with an exact file preview and a permission prompt;
- **Quick Check** (fast static pass), **Deep Audit** (tests/build/reliability) or
  **Ship Check** (typecheck, lint, verification stack and the strict release gate).

Existing files are never silently overwritten: OpenPitStop updates its own generated files,
leaves user-authored files alone, keeps a backup and writes a local install manifest. Undo
with `pitstop install --rollback`.

Non-interactive use stays non-interactive. In CI or a pipe, `pitstop` prints a short status
and exits without waiting for input or writing anything. `pitstop --help` remains available,
`pitstop --setup` repeats the setup, `--no-input` disables prompts and `--skip-onboarding`
exits immediately. Every pre-existing command keeps its own behavior.

Prefer explicit commands, or need a quick scan without a global install?

```bash
pitstop ask "understand this repo"
npx openpitstop try .
```

`try` runs the lighter checks and saves a baseline. It does not run the full test/build
stack; duration depends on the repository and installed tools.

### One command for the whole repository

```bash
pitstop scan .
```

`pitstop scan` sweeps the repository once and runs every check OpenPitStop has: dependency
graph, static security, duplication, tests, reliability, accessibility, DevEx, typecheck,
lint, and the deep engineering-quality audit. It prints a pass/fail/attention table, the
OpenPitStop score and the Engineering Quality Score, then writes both JSON evidence
(`.pitstop/scan-latest.json`) and a readable Markdown report (`.pitstop/scan-latest.md`).
Use `--report <file>` to choose the Markdown path, `--json` for automation, and `--reuse`
only when the sealed baseline still matches the current inputs. Timestamped scan and audit
history is pruned to the latest 20 files plus the live `*-latest` artifacts.

A skipped check is never counted as passed. Missing tools, an unreadable manifest or a
failed analyzer stay visible with their reason, and the audit lowers its confidence and
widens its band instead of calling the repository clean.

For CI, turn the same scan into a gate:

```bash
pitstop scan . --fail-on high --min-score 80
```

The command exits `1` when a confirmed active finding is at or above the chosen severity,
the Engineering Quality Score is below the minimum, or any check failed or errored. Use
`--fail-on new` to gate only findings absent from the sealed baseline (without a baseline,
every active finding is new). Potential and
unproven findings stay visible but do not fail the gate. A minimum
score fails closed when there are no auditable source files, instead of treating an empty
repository as a perfect one. Exit codes: `0` passed, `1` gate failed, `2` usage or invalid
input, `3` ledger integrity abort (takes precedence over a gate failure), `4` internal crash.

Natural language works without memorizing commands:

```bash
pitstop find vulnerabilities
pitstop scan everything
pitstop audit engineering quality
```

These route through the same fixed, local command builder as `pitstop ask`; they never
execute shell text. Use `pitstop ask "<request>" --dry-run` to preview a side-effecting
request, or `pitstop <command> --help` for the exact options.

### Keep OpenPitStop current

```bash
pitstop update            # install the latest npm release
pitstop update --check    # check without installing
pitstop-update            # standalone binary, same behavior
```

When the installed version is already current, the command prints exactly
`You're up to date with OpenPitStop!!`. Updates install the global npm package and verify
the installed version before reporting success; `--dry-run`, `--json`, `--tag` and
`--registry` are available for automation.

### Check at three depths

| Command | Runs | Honest limit |
|---|---|---|
| `pitstop check quick .` | Project understanding, dependency graph, static security, duplication, accessibility, DevEx | Tests, build and flaky detection are reported as skipped |
| `pitstop check deep .` | The full analyzer scan: dependency graph, security, duplication, tests, reliability, accessibility and DevEx | Missing tools/layers remain visible as skipped; run `pitstop scan` for the complete scan plus deep audit and typecheck/lint |
| `pitstop check ship .` | Deep scan plus typecheck, lint, build, verification stack and strict gate | Insufficient evidence returns a nonzero exit; it is never presented as ready |

Every check writes sealed evidence to `.pitstop/check-latest.json`, explains the highest
priority finding (what, where, why it matters, confidence, reproduce, verify, fix), lists
skipped checks with reasons, and ends with concrete next steps. `--json` returns the same
report for automation. Quick/deep exit `0` when the check completed; ship propagates the
strict gate exit code (`0` verified, `1` failed/unproven, `2` tamper/cheat).

### Review the changed lines

```bash
pitstop review                    # working tree vs HEAD
pitstop review origin/main        # working tree vs origin/main
pitstop review --json             # machine-readable packet
```

`pitstop review` runs the quick baseline, compares the working tree (including untracked
files) against a base ref, and separates findings on added or modified lines from
findings that merely sit in changed files. It writes a PR-ready Markdown packet
(`.pitstop/review-latest.md`) and a sealed JSON packet (`.pitstop/review-latest.json`)
with the evidence digest. Changed-line attribution is file/line overlap, not blame;
tests, build, flakiness and the verification stack are not run in quick review. See the
[review guide](docs/review.md).

### Keep gate policy in the repository

`.pitstop/profile.json` is loaded automatically by `pitstop gate` and `pitstop scan`;
explicit CLI flags still win. Put the minimum score, strictness, required layers and
scan fail-on policy in one reviewed file:

```json
{
  "schemaVersion": 1,
  "gate": { "score": 70, "strict": true, "require": ["stack", "baseline"] },
  "scan": { "failOn": "high", "minScore": 65 }
}
```

Invalid profiles fail early instead of silently disabling a gate. `--profile` forces the
default path and `--profile <path>` loads a custom file. See
[policy profiles](docs/policy-profile.md).

### Audit the whole repository, not just the diff

| Command | Runs | Honest limit |
|---|---|---|
| `pitstop audit .` | Repository index, eight measured areas, traceable Engineering Quality Score, risk predictions and a 15-section report | Static patterns, not runtime proof; every non-JS/Python source language gets lexical rules only, disclosed as such and never called clean |
| `pitstop audit . --mode quick` | Fast index and rules pass | Security, git churn and full analyzers are skipped; the report says so |
| `pitstop audit . --mode full` | Deep pass plus existing security/test/reliability/build analyzers | May execute the project's test/build scripts; not a penetration test, coverage run or certification |
| `pitstop audit . --fix-plan` | A sealed, line-checked plan of deterministic patches | Nothing is edited; apply in an isolated worktree with `--yes` |

Every audit writes sealed evidence to `.pitstop/audit-latest.json` (unless `--no-persist`),
maps every score point to a finding, and separates confirmed, potential and unproven
claims. Both `pitstop audit --fail-on high` and the complete `pitstop scan --fail-on high`
fail only confirmed active findings at or above that severity; potential/unproven findings
remain visible in the report but are not treated as proof for a CI gate.
Seals are SHA-256 content checksums: tamper-evident, not tamper-proof against someone who
can rewrite the artifact and recompute the digest. Set `PITSTOP_EVIDENCE_KEY` (or
`PITSTOP_EVIDENCE_KEY_FILE`) and every seal also carries an Ed25519 signature over its digest
metadata; a verifier that pins only `PITSTOP_EVIDENCE_PUBLIC_KEY` can distinguish a document
OpenPitStop wrote from one that was re-digested. `pitstop evidence-keygen` creates the pair,
and `pitstop gate --require-signature` fails when a signature is absent or unverifiable.
The v2 seal covers nested evidence; v1 legacy reports stay readable with that limitation
stated explicitly.
[Audit guide](docs/audit.md).

### See language support and attack surface

| Command | Runs | Honest limit |
|---|---|---|
| `pitstop languages .` | Detection, parser, analyzer, test/build, framework and verification support per language | `Parsed` is not `Analyzed`; `Verified` is never inferred. [Details](docs/languages.md) |
| `pitstop map .` | Candidate routes, entry points, auth/data-path evidence and infrastructure | Routes and path labels are leads, not live reachability or permission proof |

JavaScript/TypeScript use Babel, Python uses an indentation-aware lexical index, and every
other recognized source language is indexed lexically by the audit: string/number
literals, hardcoded URLs and paths, repeated magic numbers, long lines and comment
stripping, with **no AST, call graph or language-specific semantics**. The broader
`pitstop languages` capability uses Tree-sitter or an explicitly labeled heuristic when a
grammar is installed; that is separate from the audit and is never implied by it. Missing
grammars and tools stay visible. Built-in static security rules now include targeted
checks for Rust, C/C++, Go, Java/Kotlin, Ruby, PHP, C# and other supported extensions;
they are pattern rules, not taint proof. See the [language boundary](docs/languages.md).

Install the slash command into your coding CLI, then speak naturally:

```bash
pitstop install
```

```text
/pitstop find vulnerabilities in this repo
/pitstop find and fix vulnerabilities in this repo
/pitstop audit this repo
/pitstop review my changes
```

PitStop executes the matching workflow internally. The host CLI handles the slash
command; the terminal equivalent is `pitstop ask "find vulnerabilities in this repo"`.
Static vulnerability searches need no model call and do not boot the app.

Then say what you need:

| Your request | PitStop runs internally |
|---|---|
| `pitstop find vulnerabilities` | Complete repository scan, including the deep audit |
| `pitstop scan everything` | Same complete scan; no `ask` prefix needed |
| `pitstop ask "check the security of this app"` | Static security review; no app boot |
| `pitstop ask "check tests types lint and build"` | Discovered verification layers, with failure diagnosis |
| `pitstop ask "review my changes"` | Repo understanding → architecture → verification stack → evidence gate |
| `pitstop ask "did my agent cheat"` | Test and verification integrity checks |
| `pitstop ask "can I ship this"` | Strict gate; `UNPROVEN` returns a failure exit code |
| `pitstop ask "show my budget"` | Recorded scan/test/build activity |
| `pitstop ask "what should I do next"` | Next action and remaining work |

The router runs locally and makes **no LLM call**. It recognizes common requests; it is
not a general language model. Unknown requests and unsupported constraints run nothing.
The same router accepts an unknown first phrase directly (`pitstop find vulnerabilities`)
and rewrites it to a fixed `ask` argv; it never runs shell text. Use `--dry-run` to preview,
`--repo ./app` to select a repository, or `--json` for a machine-readable routing preview.
The executed command's exit code is preserved.

Actions that write source, launch a paid agent, install integrations, or actively attack
an app are previewed until you add `--execute`:

```bash
pitstop ask "make this safe" --dry-run
pitstop ask "make this safe" --execute
pitstop ask "attack my app" --execute
```

`make this safe` runs the supported deterministic fix workflow. It does not promise to
repair every issue. `attack my app` runs the live security checks without silently applying
fixes. Test and build checks execute your repository's scripts; use trusted repositories.

## The engineering loop

```mermaid
flowchart LR
    A[Understand the repo] --> B[Plan and boundaries]
    B --> C[Make a scoped change]
    C --> D[Tests, types, lint, build]
    D --> E[Architecture and security]
    E --> F[Regression and acceptance evidence]
    F --> G[Gate and next action]
    G -->|More work needed| B
```

| Engineering question | Evidence PitStop provides |
|---|---|
| What system am I changing? | Languages, frameworks, entry points, module map, verification commands, CI and CODEOWNERS |
| What may this change touch? | A sealed plan, declared import boundaries, protected/forbidden paths and scope checks |
| What else does this change reach? | Reverse import graph: dependents with hop distance, affected modules, routes at risk, matching tests, declared constraints and the ordered checks to run (`pitstop impact`) |
| Why did verification fail? | Per-layer results and diagnoses: assertion, type error, missing dependency, lint, environment or timeout |
| Does the change fit this repo? | Declared architecture rules, ownership routing and suspicious shortcuts in the diff |
| Did the fix address the actual bug? | The same verification against a known-bad baseline and the candidate |
| Did it meet the requirement? | An acceptance contract with command, HTTP and file criteria |
| Did it break existing behavior? | Check-level baseline/candidate comparison and optional repeated runs |
| Why trust the verdict? | Inspectable artifacts, content digests, evidence references and explicit missing checks |
| How do I know the detector still works? | Two reproducible benchmarks: self-authored vulnerable/fixed fixtures with documented misses and denominators (`pitstop bench`), plus pinned third-party repositories with human-adjudicated labels and measured precision/recall (`pitstop bench-external`) |

Repo awareness is structural analysis and declared rules. Semantic design judgment still
belongs to the developer and host agent. A plan or gate checks behavior within its scope;
it does not prevent a separately running agent from editing files.

## Feature tour

### Understand, plan and protect the architecture

`understand` discovers the repository's structure and tools. `plan` records the goal,
steps, expected paths and verification commands before source patching.
`architecture-check --against-plan` checks scope, declared import boundaries, protected
paths, forbidden paths, CODEOWNERS routing and shortcuts in the diff.

Configure boundaries in `openpitstop.architecture.json` or `.pitstop/architecture.json`.
Protected-path approval is recorded through an explicit option; it is not an authenticated
human identity. [Configuration and examples](docs/repo-discipline.md).

`map --architecture` maps modules, cross-module dependencies, cycles, routes, data
relationships, external services and boundary violations from the checkout. `impact`
walks the reverse import graph from a diff: dependents at each hop with the importer that
led there, affected modules, routes at risk, tests that import or pair with the change,
declared constraints, and the checks to run in order. `plan` records that impact inside the
sealed plan and derives the verification commands from the repository when you omit them.
Both commands state their limits instead of implying reachability or coverage.
[Architecture and change impact](docs/architecture.md).

### Measure the detector

`bench` runs the analyzer against fixtures that live in the repository: vulnerable and
fixed pairs of the same defect, benign near-misses, documented misses, a documented false
positive and a stack the rules do not read. It publishes the counts it can defend — expected
findings, detected, missed, precision and recall with their denominators, pairs that
discriminate, and skipped coverage — plus the limits that keep the numbers in context.
`--json` is the machine-readable report; `--strict` turns an unmet expectation into a
non-zero exit for CI.

`bench-external` is the independent half: it clones pinned commits of repositories written
by other people, analyzes the declared files, and compares the result with labels a human
adjudicated by reading the same source. A label matches only a finding category inside its
line window; any other scoped finding counts as a false positive. The corpus is small and
stated as such, so its precision and recall are a case study, not a claim about arbitrary
repositories. `--offline` reuses only verified caches, and a checkout that differs from the
pin is a hard error rather than silently scanning the wrong tree. `--no-taint` re-runs the
same corpus with the interprocedural dataflow pass switched off, so the report shows what
that pass adds rather than asking you to take it on faith.
[Benchmark methodology and current numbers](docs/benchmark.md).

### Scan and score

`scan` combines dependency graphs, security, duplication, tests, performance, accessibility,
reliability and developer-experience checks. Findings include locations and fix guidance;
related findings are grouped. Optional missing tools are reported as skipped.

The **0–100 score** summarizes the categories that ran, with an explicit cap when a required
signal is missing. It is not a probability of correctness or security: always read the coverage
and skipped categories alongside it.
Verification is one of those categories: a failed typecheck, lint or build layer lowers the score.
A skipped layer is omitted from the average rather than counted as a pass, and missing tests,
security or a dependency graph cap the headline with the reason printed beside it — including
an older persisted record that omits the graph field entirely. The separate **Structural audit**
score is a code-quality audit; runtime verification is reported separately. A repository with
source files but no tests gets a confirmed `no-tests` audit finding instead of a perfect
testing score.

### Test pyramid and failure diagnosis

`test` discovers unit, integration and E2E layers separately and reports failing test names
when the runner exposes them. `verify-stack` adds typecheck, lint and build with targeted
failure diagnosis. Missing layers are visible, not fabricated passes. A failing layer
returns a nonzero exit. [Verification stack](docs/repo-discipline.md).

### Security testing and fixes

`pen --static` reviews supported patterns without booting the app. `pen` also starts the
local application and sends supported attack probes, recording requests, responses and
intercepted outbound activity. Findings distinguish static indications from runtime evidence.
The [security matrix](docs/security.md) describes the built-in checks; optional Semgrep
adds a separate SAST engine. JavaScript/TypeScript also gets two bounded dataflow passes:
the Babel pass follows request values by name and import, and the TypeScript-checker pass
resolves declared parameter types and symbols across files, so a renamed `httpReq: Request`
is still a source. Both are bounded and reported as `[indicated]`, never as exploit proof. Scans also include infrastructure analysis (Docker,
Compose, Kubernetes/Helm, Terraform, GitHub Actions, SQL and config), promoted
business-logic/access-control findings (IDOR, price tampering, JWT weakness), and a
deterministic risk score that distinguishes "this file contains a route" from proof
that a vulnerable line is reachable. `pitstop inspect` shows the score and its reasons.

`pen --fix` writes repro tests for supported findings and patch files for a small set of
deterministic fixes, including Express header hardening. It does not apply source patches.
`fix` runs understand → scan → generate → plan → apply → recheck security → stack and gate.
Automatic source patching requires a clean git tree, creates a `pitstop/fix-*` branch,
respects protected paths and the plan, and never commits or pushes. `--no-apply` keeps
source patches for review but still writes repro tests and reports. Unsupported fixes
remain explicit work for you or your agent.

**Execution boundary:** live pen, payment attacks and their generated repros run in a
disposable Linux Docker container: no external network, read-only root and input mounts,
non-root user, no capabilities, and bounded CPU/memory/processes/time. Only a sanitized
copy is exposed; `.git`, `.env*`, common credential files and host environment secrets
are excluded. There is no automatic host-execution fallback.

Install/start Docker once, then prepare the default Node image:

```bash
docker pull node:22-bookworm-slim
pitstop ask "attack my app" --execute
```

Missing Docker, missing dependencies or an unbootable app produces an aborted check,
never a clean security verdict. Non-Node/native dependencies need a prepared Linux image
selected with `PITSTOP_SANDBOX_IMAGE`; use a trusted image with Node and your runtime.
Dependencies must already work on Linux; the isolated run cannot download them.
See [execution and spending controls](docs/release-controls.md).

### Verification beyond a green suite

| Layer | What it checks | Guide |
|---|---|---|
| `baseline-verify` | Verification fails on a known-bad commit and passes on the candidate; verification identity stays consistent. An intended-failure predicate distinguishes the bug from environment failure. | [Baseline](docs/baseline-verify.md) |
| `state-verify` | Structured file-change claims against actual filesystem and git state | [State](docs/state-verify.md) |
| `verifier-check` | A known-good case passes and an explicit known-bad case fails | [Falsifiability](docs/verifier-check.md) |
| `holdout-verify` | An externally maintained suite checks the committed candidate with redacted results | [Holdout](docs/holdout-verify.md) |
| `acceptance-verify` | Observable requirements defined in a pinned contract | [Acceptance](docs/acceptance-verify.md) |
| `regression-check` | Previously passing checks versus the candidate; new, missing and flaky checks remain distinguishable | [Regression](docs/regression-check.md) |
| `integrity` | Deleted/focused/weakened tests, hardcoded passes, suppression creep and other suspicious diff patterns | [Real examples](docs/caught-in-the-wild.md) |

These layers need meaningful contracts, baselines or suites. `flow` runs configured
stages and reports others as skipped. Git worktrees isolate checkouts, not process
permissions. A holdout is hidden only when the host's filesystem permissions actually
keep it outside the editing agent's reach.

### Gate and evidence chain

`gate` combines live measurements and saved verification layers. Its decision order is
`CHEAT → BLOCKED → FAILED → UNPROVEN → VERIFIED`. `explain` shows the evidence chain;
`honesty` exposes limitations and supporting measurements.

```bash
pitstop gate --strict --require stack,architecture,acceptance,regression
```

In strict mode only `VERIFIED` exits `0`; insufficient or failed evidence exits `1`,
and detected integrity manipulation exits `2`. Legacy `gate` without `--strict` can
exit `0` with `UNPROVEN` for compatibility. Required layers never silently disappear.
Other commands have their own exit contracts; inspect `--help` and the linked guides.

Artifacts use canonical SHA-256 content digests. They detect edits that do not update
the digest; they are **not cryptographic signatures from a trusted external signer**.
Someone with write access can recompute them. Keep authoritative verification and
holdouts in trusted CI or a separate permission boundary. Every passing historical gate
layer must match the current source snapshot, Git state, policy and PitStop engine.
Missing/old bindings or changed inputs become `UNPROVEN`; commit-based checks also
require that exact clean candidate. Contract and holdout changes invalidate their results.
[Evidence semantics](docs/explain.md).

### Payment proofs, drift and repros

`scan --ledger` replays duplicate webhooks, concurrent submissions and delayed retries
through a mock payment gateway. Duplicate charge receipts provide evidence for the
tested scenario. Proxy-only stacks have weaker observation coverage, while Docker still enforces the
network boundary. This does not prove all payment behavior.

`pen` compares comparable runs to identify new, disappeared and escalated findings.
A disappeared finding is a signal to investigate; preserve and replay the regression
test to establish that the fix holds. `repro <id>` generates and runs supported repros;
unsupported findings need a developer-written check. [Demo](docs/demo.md).

### Keep the loop affordable

- **No model required** for intent routing, structural discovery, built-in scans and
  verification. Your chosen agent uses its own provider credits when it reasons or edits.
- **Content-aware reuse:** `scan --reuse` checks the baseline digest, file contents and
  paths, git HEAD, scan options and selected engine/environment settings. Deleted files,
  backdated edits and dot-directory changes invalidate reuse. Quick scans cannot replace
  full scans. Snapshots are checked before and after measurement.
- **Bounded freshness:** cached scans expire after one hour; live ledger checks are not
  reused. Symlinks, unreadable inputs and snapshot size limits force a fresh scan.
  Generated/dependency directories are excluded. Reuse is an iteration optimization,
  not release evidence: run fresh checks after changing installed tools, dependencies,
  services or environment variables outside the recorded inputs.
- **One shared agent budget:** `drive` defaults to three total launches, ten minutes
  and 48,000 total prompt characters across every finding. Change these with
  `--max-agent-calls`, `--max-seconds` and `--max-prompt-chars`. Repeated identical
  failures stop retries; concurrent/nested drive sessions are refused.
- **Optional dollar ceiling:** `drive --max-cost-usd 1` divides one allowance across
  all launches using Claude print mode’s native budget flag. Providers without an
  enforceable adapter refuse this request before an agent starts.
- **Honest accounting:** `budget` reports recorded test/build time and activity counts.
  It cannot read your agent's token bill, prove cache savings or promise a dollar amount.

`memory` keeps decisions and rejected approaches; `ready-check` explains reuse eligibility;
`doctor` explains missing tools. `watch` rescans during editing, while `trends` and `digest`
show the repository's recorded progress.

## Install into your coding CLI

```bash
pitstop install --dry-run          # preview every path; write nothing
pitstop install --agents cursor    # configure one detected agent
pitstop install                    # configure every supported target
pitstop install --rollback         # undo the most recent install transaction
```

The installer writes agent instruction files and shows every destination. Files generated
by OpenPitStop carry a managed marker. With `--force`/`-y` they are updated deliberately and
the previous content is backed up under `.pitstop/install-backups/`; user-authored files are
otherwise left untouched. `--uninstall` removes managed files only unless `--force` is used.
Use `--no-subcommands` to install just `/pitstop`. `pitstop prompt` prints the full workflow
for inspection or manual installation. In a host that supports the installed command, use
`/pitstop` or `/pitstop check the security of this app`.

### Use OpenPitStop from any agent over MCP

```bash
pitstop mcp          # stdio MCP server; the host agent calls the tools
```

Pitstop MCP exposes `pitstop_understand`, `pitstop_map`, `pitstop_scan`,
`pitstop_release_gate`, `pitstop_reproduce` and `pitstop_bench`. The gate reads sealed
evidence, so an agent that claims a fix works still needs a verdict from OpenPitStop's own
records; a missing or tampered baseline is never a pass. Only `.pitstop/` and a repro test
file are written, and nothing on stdout is anything but JSON-RPC. Configuration snippets for
Claude Code, Cursor, VS Code, Gemini CLI, Codex CLI, OpenCode and other stdio hosts are in
the [MCP guide](docs/mcp.md).

### Dismiss findings without hiding them

False positives and accepted risks are scoped, explained and time-limited:

```bash
pitstop suppress security-19c390c6 --kind false-positive --reason "sanitized by the upstream allowlist"
pitstop suppress security-19c390c6 --kind accepted-risk --reason "legacy path" --expires 2026-12-31
pitstop suppress --rule xss --path 'src/legacy/**' --reason "component scheduled for removal"
pitstop suppress --list
pitstop suppress --remove sup-1a2b3c4d
```

A finding-specific dismissal is bound to the finding's code fingerprint. If the relevant
code changes, the old dismissal stops applying and the finding is reconsidered. Expired
dismissals stop applying too. Dismissed findings stay visible in scan history and reports
and are excluded from active counts and the score, but they are not exported to SARIF by
default so code scanning does not open alerts for findings the project already accepted.
[First-run and trust controls](docs/first-run.md).

| Bundled target | Command location |
|---|---|
| Claude Code | `.claude/commands/pitstop.md`, plus a skill template |
| OpenCode | `.opencode/commands/pitstop.md` and configured user locations |
| Kilo | `.kilo/commands/pitstop.md` and legacy workflow locations |
| Antigravity | `.agent/workflows/pitstop.md` and legacy workflow locations |
| Gemini CLI | `.gemini/commands/pitstop.toml` |
| Codex CLI | `~/.codex/prompts/pitstop.md` |
| Cursor command files | `.cursor/commands/pitstop.md` |
| Other agent CLIs | Export `pitstop prompt` into their supported custom-command format |

Portable instructions can be used with FreeBuff, Grok Build, MUSE Code and other CLIs
that accept them; those integrations are not automatically validated by the presence of
a Markdown file. Host versions determine command invocation and argument syntax.
The shipped installer does not provide a dedicated Codex desktop-app or Codex VS Code
extension integration. [Installer targets](src/installer/targets.ts).

## Every command, by job

| Job | Commands |
|---|---|
| Start and navigate | bare `pitstop`, `check`, `review`, `audit`, `scan`, `ask`, `next`, `try`, `demo`, `update` / `pitstop-update` |
| Understand, map and plan | `understand`, `languages`, `map`, `impact`, `plan`, `architecture-check`, `memory` |
| Measure and diagnose | `scan`, `check`, `audit`, `test`, `verify-stack`, `doctor`, `ready-check`, `bench`, `bench-external` |
| Triage findings | `inspect`, `suppress` |
| Fix and inspect | `inspect`, `repro`, `drive`, `fix` |
| Security | `pen`, `pen --static`, `pen --fix`, `scan --ledger` |
| Verify | `verify`, `flow`, `gate`, `integrity`, `baseline-verify`, `state-verify`, `verifier-check`, `holdout-verify`, `acceptance-verify`, `regression-check`, `evidence-keygen` |
| Explain and share | `explain`, `honesty`, `report`, `share`, `trends`, `digest`, `budget` |
| Integrate | `install`, `prompt`, `watch`, `ci`, `mcp` |

Use `pitstop <command> --help` for exact options. `report --html` produces a self-contained
HTML report and a README badge; `report --sarif` exports active standardized findings with
stable fingerprints, confidence and source tool. `share` creates a
screenshot-ready card. `ci` produces PR-ready reports, and `install --hooks` installs a
pre-commit gate. See the [GitHub Action guide](docs/github-action.md),
[repository workflow guide](docs/repo-discipline.md) and [MCP guide](docs/mcp.md).

## Reality check

OpenPitStop is a young project, not a mature platform. It is currently maintained by one
contributor, has no independent security review or field study, and the launch video is a
demo, not adoption evidence. The honest answers matter more than the tagline:

| Question | Honest answer today |
|---|---|
| Does it understand my repository? | It maps structural facts: languages, imports, dependency graph, tests, routes, architecture rules and risk areas. JS/TS always has parser-backed paths; Python has them when a local interpreter is available, with lexical fallback otherwise. Import graphs cover JS/TS, Python, Go module imports and Rust module paths. Other languages get lexical audit coverage marked `semantic: lexical`; `pitstop languages` can add optional tree-sitter parsing when a grammar is installed, but there is no general call graph or claim of semantic parity. |
| Can it find vulnerabilities? | It finds common, pattern-visible classes and can run opt-in scripted probes. It does not synthesize novel business-logic exploits or reason like a context-aware human pentester. False positives and missed context-heavy bugs are expected. |
| Will it work in my monorepo? | Declared npm, pnpm, Yarn and Bun workspaces are discovered, and workspace test scripts can run through one recursive command. Root build markers (Make, CMake, Bazel, Maven, Gradle, Cargo, Go, Swift, .NET, Just, Task, Mix and others) are reported. Configure/install steps are never guessed; nested build files may be missed. |
| Is it a drop-in replacement for my current tools? | No. If you already run a mature CI, SAST, architecture linter or security program, keep it. OpenPitStop is an optional local workflow and evidence layer, not a substitute for those controls. |
| Is it proven at scale? | No. The test suite, self-authored fixtures and the pinned external corpus are useful engineering checks, but twelve labels in three third-party repositories are a case study, not an independent field study of large repositories. Treat first results as hypotheses to verify. |

Evaluate it on your own code, not on the demo:

```bash
pitstop scan . --fail-on high --min-score 70
```

Read `.pitstop/scan-latest.md`; verify each high-severity finding in context, record false
positives, and compare two runs before adding the gate to CI. A green local scan is evidence
about the checks that ran, not a statement that the application is secure.

See [real-world readiness](docs/real-world-readiness.md) for the validation method, known
limits and what would count as stronger evidence.

## Where OpenPitStop fits

OpenPitStop's focus is the engineering workflow around a change. Specialized tools
remain useful alongside it; the project does not claim universal detection superiority.

| Tool | Documented focus | Relationship to OpenPitStop |
|---|---|---|
| [Strix](https://github.com/usestrix/strix) | Agentic security investigation, exploit validation and remediation; also documents CI and continuous testing | A deeper security-testing option. PitStop concentrates on local checks, architecture rules, regression contracts and evidence gates across the change lifecycle. |
| [Semgrep](https://docs.semgrep.dev/getting-started/quickstart) | Rule-based static security analysis and broader security products | Optional SAST integration already exists through `PITSTOP_SEMGREP_CONFIG`. |
| [CodeQL](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-code-scanning) | Queries over a code database for security analysis | Complementary analysis; no built-in CodeQL execution integration is claimed. |
| [ZAP](https://www.zaproxy.org/docs/automate/automation-framework/) | Web security automation, authenticated contexts and active/passive scanning | Broader web-testing infrastructure; a future adapter would complement the built-in probes. |
| [Aider](https://aider.chat/docs/repomap.html) | AI coding with repository maps and relevant context | A host editing agent; PitStop adds independently executed checks around its changes. |

Research checked **2026-09-25** against the linked primary sources; the command surface was
re-verified for **2026-12-31** (1.16.0). This is a capability comparison, not a benchmark.
[Detailed audit, research and next milestones](docs/engineering-review.md).

## Architecture and limits

The TypeScript CLI dispatches commands to analyzers, repository-understanding modules,
security probes and verification engines. Results live in `.pitstop/`; the report and
gate layers consume them. Templates instruct the host coding agent, and `drive` can invoke
that agent. `fix` is the separate, limited deterministic patch path.

The strongest built-in coverage is JS/TS and Node application workflows. Native test
runners and optional tools extend other stacks, but support varies by feature. Architecture
checks rely on declared rules and supported import patterns; they do not infer a complete
system design. Static findings can be false positives, and live probes can miss vulnerabilities.
Acceptance contracts and tests are only as strong as the behavior they assert.

Linux and Windows are included in CI. Passing these fixtures does not establish correctness
for every repository, framework or environment. No tool can promise to remove all engineering
problems or make every application secure.

## Privacy

OpenPitStop has no telemetry service or hosted account requirement. Dependency audits,
opt-in external tools, repository scripts and a host coding agent may access the network.
Reports can contain code locations and security evidence; review them before sharing.
See [PRIVACY.md](PRIVACY.md) for the connection and storage details.

## Contribute

The most useful contributions are reproducible bugs, meaningful verification fixtures,
framework adapters and measured false-positive reductions. Start with
[CONTRIBUTING.md](CONTRIBUTING.md) and the [engineering roadmap](docs/engineering-review.md).

If PitStop catches a real failure, share the minimal reproduction and its evidence.
[Star the project](https://github.com/Krish-1507/OpenPitStop) or
[open an issue](https://github.com/Krish-1507/OpenPitStop/issues).

[Apache-2.0 License](LICENSE) · Built by **Krish J**
