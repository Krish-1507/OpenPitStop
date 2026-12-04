# External pinned-repository benchmark

This directory is the independent half of the benchmark. `bench/` contains
small fixtures written by OpenPitStop itself; those are useful regression
tests, not evidence of real-world detection. This corpus starts from **other
people's code**, pinned to a commit, with labels adjudicated by reading that
code and its documentation.

## What it measures

For each repository:

- **recall** = adjudicated labels with a matching scoped finding / all labels.
- **precision** = matched labels / (matched labels + scoped findings matching no label).
- A finding matches only when its analyzer category is one the adjudicator
  accepted **and** its line falls inside the label's window. Same-category
  findings elsewhere in the file are false positives for that label.
- Findings outside the declared `scope` are reported but never silently
  counted as hits or false positives.

Skipped/offline checkouts are disclosed and excluded from the metrics. The tool
never scans the default branch and calls it the pinned commit: a checkout whose
HEAD does not match the pin is a hard error.

The report records `engines` so the numbers always say which passes produced
them. `--no-taint` measures the pattern rules alone; the default measures the
pattern rules plus the bounded interprocedural dataflow pass.

## Corpus v1

| Repository | Commit | License | Labels |
|---|---|---|---|
| [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | `c5cb68a7084e4ae7dcc60e6a98768720a81841e8` | Apache-2.0 | 3 |
| [Snyk Goof](https://github.com/snyk/goof) | `add14ba59e98240d9e00a235dd7d42cd61ae9912` | Apache-2.0 | 3 |
| [Damn Small Vulnerable Web (DSVW)](https://github.com/stamparm/DSVW) | `9ca3c9acf3defa0a6148d40e5f5cebeb5dcbb908` | Unlicense | 6 |

NodeGoat labels:

1. **code-injection** - `app/routes/contributions.js:32-34` evaluates
   `req.body.preTax/afterTax/roth` with `eval()`.
2. **open-redirect** - `app/routes/index.js:72` passes `req.query.url` to
   `res.redirect`.
3. **ssrf** - `app/routes/research.js:15-16` concatenates `req.query.url`
   into `needle.get`.

Goof labels (scope is `routes/index.js` only; the rest of the application is
outside the measured set):

1. **command-injection** - `routes/index.js:174` interpolates a request value
   into `exec()`.
2. **open-redirect** - `routes/index.js:29` and `:74` pass the request-derived
   `redirectPage` parameter of an exported handler to `res.redirect`.
3. **authentication** - `routes/index.js:339` compares a submitted password
   with `===` against the stored value.

DSVW labels (scope is `dsvw.py` only; `tests/fixture.py` is intentionally
vulnerable example code and is not counted):

1. **sql-injection** - `dsvw.py:22` concatenates `params["id"]` into the
   user-lookup SQL passed to `cursor.execute`.
2. **command-injection** - `dsvw.py:31` builds `nslookup <domain>` from
   `params["domain"]` with `shell=True`.
3. **sql-injection** - `dsvw.py:42` %-formats `params["comment"]` into the
   comment insert.
4. **sql-injection** - `dsvw.py:61` concatenates the submitted username and
   password into the login query.
5. **data-exposure** - `dsvw.py:61` uses `SELECT *` on the login query, so
   the password column ships with every row returned.
6. **authentication** - `dsvw.py:61` compares request input to the stored
   plaintext password with no key-derivation function anywhere in the repo.

These are true positives by source reading, not by running an exploit. The
applications are not started by this benchmark.

## Measured result (corpus v1, engines: pattern-rules + interprocedural-taint)

| Repository | Labels | Detected | False positives | Precision | Recall | Verdict |
|---|---|---|---|---|---|---|
| OWASP NodeGoat | 3 | 3 | 0 | 100% | 100% | all-detected |
| Snyk Goof | 3 | 3 | 0 | 100% | 100% | all-detected |
| DSVW | 6 | 6 | 0 | 100% | 100% | all-detected |
| **Combined** | **12** | **12** | **0** | **100%** | **100%** | |

Ablation, same pins and labels, pattern rules only (`--no-taint`):

| Repository | Detected | Precision | Recall |
|---|---|---|---|
| OWASP NodeGoat | 2/3 | 100% | 66.7% |
| Snyk Goof | 2/3 | 100% | 66.7% |
| DSVW | 6/6 | 100% | 100% |
| **Combined** | **10/12** | **100%** | **83.3%** |

The two labels the ablation misses are exactly the cross-function flows: the
NodeGoat SSRF value is built in the route and handed to `needle.get` one
statement later, and the Goof redirect leaves the exported handler through the
`redirectPage` parameter of `adminLoginSuccess`. The dataflow pass adds both
without adding a false positive on any repository. DSVW is deliberately small
and direct, so its six labels are found by the pattern rules alone; it is
coverage for the Python rules, not a test of the taint pass. This is a
measurement of twelve labels, not a claim that the analyzer is complete.

## Run it

```bash
npm run bench:external
# or, without a build:
npx tsx src/cli.ts bench-external bench/external --markdown
```

Checkouts are cached under the OS temp directory. `--offline` reuses only the
pinned cache and reports a miss as skipped. `--strict` exits `1` when a label
is missed or an unmatched scoped finding is reported.

## Honest limits

- **Twelve labels on three repositories is a case study, not a field study.**
  The precision/recall numbers describe these files; do not present them as an
  estimate for arbitrary repositories. 100% precision on twelve labels means
  twelve labelled defects and no reported finding outside a label window; it
  does not mean the analyzer is quiet on other code.
- Two repositories are JavaScript and one is Python. There is no external corpus
  for Go, Ruby, PHP, Java or C#, and one small Python application is not evidence
  that the Python rules generalize.
- The scanner sees only static syntax. It does not run the applications, so it
  cannot prove exploitability, and a missed label is a missed lead rather than
  a proven-safe line.
- Adding a label is an adjudication: a human must read the source and record
  why the line is a vulnerability. Labels derived from scanner output would
  make the exercise circular.
- The pins are fixed. A repository that changes does not change this corpus
  until an adjudicator adds a label and pins a new commit.
