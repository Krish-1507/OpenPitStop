# Benchmark: the detector, measured on fixtures you can read

`pitstop bench` runs the built-in static security check against a fixed set of small
repositories in [`bench/scenarios`](../bench/scenarios) and reports what it found against what
each fixture records. The fixtures, the expectations and the numbers live in the repository,
so a claim about detection can be checked instead of believed.

This is a regression and honesty instrument, not a leaderboard. It answers one question —
does the shipped check still find the defects it claims, without inventing defects that are
not there? — and it publishes the cases where the answer is no.

```bash
pitstop bench                 # terminal report
pitstop bench --markdown      # the tables below
pitstop bench --json          # machine-readable report
pitstop bench --strict        # CI: non-zero when a recorded expectation is not met
```

## Published result

Rendered by `pitstop bench --markdown`; the runtime line is machine-specific and printed by
each run.

| Measure | Value |
|---|---|
| Fixtures | 22: 8 vulnerable, 8 fixed, 1 benign, 2 known-miss, 1 known-false-positive, 1 unsupported, 1 broken |
| Pairs | 8 vulnerable/fixed pairs, all discriminating |
| Expected findings | 8 |
| Detected | 8 |
| Missed | 0 |
| Precision | 100% (8 detected / 8 claims on scored fixtures) |
| Recall | 100% (8 detected / 8 expected findings) |
| False passes | 0 vulnerable fixtures produced no finding |
| Documented misses | 2, listed below and kept out of recall |
| Documented false positives | 1, listed below and kept out of precision |
| Skipped coverage | 1 (Rust), reported as not measured, never as clean |
| Runtime | about 0.1 s for the set, in-process |

### Scenarios

| Scenario | Kind | Stack | Verdict | Findings |
|---|---|---|---|---|
| `admin-route-guarded` | fixed | node | clean | none |
| `admin-route-unguarded` | vulnerable | node | detected | authorization |
| `benign-escaped-innerhtml` | known-false-positive | node | as-documented | xss |
| `benign-validated-amount` | benign | node | clean | none |
| `broken-manifest` | broken | node | survived | none |
| `command-injection-exec` | vulnerable | node | detected | command-injection |
| `command-injection-execfile` | fixed | node | clean | none |
| `env-jwt-secret` | fixed | node | clean | none |
| `inline-jwt-secret` | vulnerable | node | detected | authentication |
| `known-miss-sql-in-helper` | known-miss | node | as-documented | none |
| `known-miss-ssrf-via-variable` | known-miss | node | as-documented | none |
| `password-bcrypt-compare` | fixed | node | noisy | authentication |
| `password-cleartext-compare` | vulnerable | node | detected | authentication |
| `python-command-injection` | vulnerable | python | detected | command-injection |
| `python-command-injection-fixed` | fixed | python | clean | none |
| `sql-injection-concat` | vulnerable | node | detected | sql-injection |
| `sql-injection-parameterized` | fixed | node | clean | none |
| `ssrf-allowlisted-fetch` | fixed | node | clean | none |
| `ssrf-unvalidated-fetch` | vulnerable | node | detected | ssrf |
| `unsupported-rust-service` | unsupported | rust | skipped | not measured |
| `xss-innerhtml` | vulnerable | node | detected | xss |
| `xss-textcontent` | fixed | node | clean | none |

### Pairs

| Vulnerable fixture | Fixed fixture | Result |
|---|---|---|
| `admin-route-unguarded` | `admin-route-guarded` | discriminating |
| `command-injection-exec` | `command-injection-execfile` | discriminating |
| `inline-jwt-secret` | `env-jwt-secret` | discriminating |
| `password-cleartext-compare` | `password-bcrypt-compare` | fixed-noisy |
| `python-command-injection` | `python-command-injection-fixed` | discriminating |
| `sql-injection-concat` | `sql-injection-parameterized` | discriminating |
| `ssrf-unvalidated-fetch` | `ssrf-allowlisted-fetch` | discriminating |
| `xss-innerhtml` | `xss-textcontent` | discriminating |

A pair is discriminating when the vulnerable fixture is detected and its fixed twin produces
no finding for the same defect at the same file. The fixed twin may still produce a related
finding: `password-bcrypt-compare` does, for the missing rate limiter. The benchmark counts
that scoped finding as a false positive rather than hiding it, because precision asks whether
the reported line is the labelled defect. The rate-limiter concern is real; it is simply not
the paired defect, so the pair is recorded as `fixed-noisy` and not as a clean pass.

## Documented limits

### Known misses (recall the numbers do not claim)

- `known-miss-sql-in-helper` — the SQL string is built by a helper function and the taint
  crosses a return value. The rules match at the sink, so they see `pool.query(query)` with
  nothing tainted in the window. One hop of data flow is beyond the current engine.
- `known-miss-ssrf-via-variable` — the request value is assigned to `url` one statement
  before `fetch(url)`. Same limit, different sink.

Both are real defects a reviewer must still catch. They are recorded so the gap is visible,
and `newly-detected` would mean the fixture is now stale, not that the benchmark passed.

`pitstop bench` calls the pattern rules only. The interprocedural and checker-aware
dataflow passes shipped in 1.14.0 and 1.15.0 do cross function boundaries, and both known
misses are dataflow misses, so a fixture here describes the rule stage rather than the
whole scanner. The dataflow passes are measured separately, against third-party code,
below.

### Known false positive (precision the numbers do not claim)

- `benign-escaped-innerhtml` — the value reaches `innerHTML` after an `escapeHtml` helper. The
  pattern is mitigated, the rule reports it anyway, and the fixture records that. The finding
  stays out of the precision denominator rather than being deleted.

### Not measured

- `unsupported-rust-service` — the static security rules read JS/TS, Python, Go, Ruby, PHP,
  Java and C# sources. Rust is reported as skipped coverage. A skipped fixture is never
  counted as clean and never enters precision or recall.

## Method

- The benchmark calls the same `analyzeSecurityStatic` the CLI calls. There is no benchmark
  mode and no model call.
- Fixtures are read-only inputs: a run writes no `.pitstop` directory, cache or artifact.
- Expectations describe the defect — the category a reviewer would name and, when location
  matters, the file they would point at. They are never copied from the analyzer output.
- Pairs differ only in the defect and its fix, so a passing pair shows the rule discriminates
  rather than fires on a keyword.
- Verdicts are explicit: `detected`, `partial`, `missed`, `clean`, `noisy`, `as-documented`,
  `newly-detected`, `not-reproduced`, `skipped`, `unexpected-coverage`, `survived`, `crashed`.
  `--strict` turns every unmet expectation into a non-zero exit.
- Every ratio names its denominator: precision is detected findings over detected plus
  false-positive claims; recall is detected over detected plus missed expected findings.

## What these numbers mean, and what they do not

Perfect scores on the external set mean the shipped check still matches the canonical examples
it documents, on a set that was chosen to describe those examples. The local fixture set
currently reports **8/9 precision (88.9%) and 8/8 recall**: the fixed bcrypt fixture still
triggers the missing-rate-limiter heuristic, and that scoped finding is counted as a false
positive rather than suppressed. Both sets are curated and small; neither is a sample of real
repositories, and neither can estimate field precision or recall. The honest signals are the
shape of the sets and the published gaps: 8 paired defects across two stacks, 2 recorded
misses where taint crosses a hop, 1 recorded false positive where a mitigation is unmodelled,
and 1 stack reported as not measured.

## External pinned corpus

Fixtures written by this project can only show that the rules still match their own
examples. `pitstop bench-external` measures the scanner against **other people's code**,
pinned to a commit, with labels adjudicated by reading that code and its own
vulnerability tutorials before the scanner ran.

| Repository | Commit | Labels | Detected | Precision | Recall |
|---|---|---|---|---|---|
| [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | `c5cb68a` | 3 | 3 | 100% | 100% |
| [Snyk Goof](https://github.com/snyk/goof) | `add14ba` | 3 | 3 | 100% | 100% |
| [Damn Small Vulnerable Web](https://github.com/stamparm/DSVW) | `9ca3c9a` | 6 | 6 | 100% | 100% |
| **Combined** | | **12** | **12** | **100%** | **100%** |

Every scoped finding on all three repositories falls inside a labelled line window: there are
no reported false positives in the measured scope. The same run with `--no-taint`, which
switches the interprocedural pass off, detects 10 of 12 labels (100% precision, 83.3% recall).
The two labels the rules alone miss are the cross-function flows — NodeGoat's `needle.get`
SSRF and Goof's `redirectPage` open redirect — so the ablation says what the dataflow pass
adds and what it costs (nothing, on this corpus). DSVW is a small, direct Python application;
all six of its labels are pattern-rule findings, which is coverage of the Python rules but not
of the TypeScript-checker pass.

```bash
npm run bench:external          # clone/update pinned checkouts, measure, report
npm run bench:external:strict   # exit 1 on any missed label or unmatched finding
```

The external report also records the measured **scope** (files, lines and bytes
inside the analysed source set), false positives per KLOC, and per-category
counts alongside the aggregate table. Scope is published because "no false
positive inside the measured scope" is only meaningful with its size attached.
The JSON and Markdown reports carry these fields; they are measurements of the
same pinned run, not an estimate of field precision.

### Scale and determinism

```bash
npm run bench:scale                 # default: scan src twice, compare fingerprints
npm run bench:scale -- --root . --runs 2 --budget-ms 60000
```

`scripts/scale-check.mjs` runs the static security pass, the interprocedural
taint pass, the type-aware taint pass and pen static analysis on the requested
tree. It reports file/line/byte scope and per-pass timings, then runs the whole
set again and fails if scope, issue counts or the sorted issue fingerprint
differs between runs. Timing is reported separately and is only gated when an
explicit `--budget-ms` is supplied on the machine running the check. Automated
tests cover the deterministic comparison on a small fixture; the numbers are not
a benchmark of arbitrary third-party repositories.

What these numbers do not mean: twelve labels on three applications are a case study, not an
estimate of field precision or recall. They say nothing about the Go, Ruby, PHP, Java or C#
scanners, which have no external corpus, and one small Python application is not evidence that
the Python rules generalize. And a static finding is a lead — the applications are never
started, so no label is proven exploitable here and no missed label is proven safe.

## Reproduce and gate

```bash
npm run build
node dist/cli.js bench
node dist/cli.js bench --markdown
node dist/cli.js bench --strict
```

In CI, run `pitstop bench --strict` where the fixtures are available and let a changed
verdict fail the job. When a fixture legitimately changes, update `bench/README.md` and the
tables here in the same change.

## Limits

- The static security check reads JS/TS, Python, Go, Ruby, PHP, Java and C# sources. Other
  stacks are reported as skipped coverage, never as clean.
- Fixtures are curated near-misses rather than a random sample, so precision here describes
  this set and is not a general-world estimate.
- A match is a finding category at a file with confidence `indicated`: a lead, not an exploit
  proof. Dynamic pen testing is measured elsewhere.
- The benchmark runs the analyzer pipeline in-process. CLI startup, network work, Docker
  isolation and agent calls are not part of the timing.
- A known-miss scenario records a limitation on purpose. `newly-detected` means the fixture is
  stale, not that the benchmark failed.
