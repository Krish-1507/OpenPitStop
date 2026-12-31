# Adoption checks and case-study protocol

This page describes the repeatable checks for packaging and installation, and the
format for real-world case studies. It does not publish results that were not
actually run.

## Distribution check

Run after `npm run build`:

```bash
npm run adoption:check
```

`scripts/adoption-check.mjs` verifies:

- package name, `bin` entries (`pitstop`, `openpitstop`) and Node engine range;
- required `files` entries for the built CLI, README, license, honesty docs and the MCP,
  review and policy-profile guides;
- README install and `npx` entry points;
- the built CLI reports the same version as `package.json`;
- `npm pack --dry-run --json` includes the CLI, README, license, readiness docs and the
  linked review, profile, MCP and GitHub Action guides, and excludes `node_modules`,
  `.pitstop` local state, `.env*` files and temp files.

Run `node scripts/adoption-check.mjs --json` for machine-readable output, or add
`--no-pack` for a quick metadata-only check. CI runs the full check after build.

## Manual smoke after a fresh install

The pack check does not replace installing the published package on a clean
machine. For a release candidate, record these steps with the package version:

```bash
mkdir pitstop-smoke && cd pitstop-smoke
npm init -y
npm install openpitstop@<version>
npx pitstop --version
npx pitstop scan .
```

Expected: the version matches the release, `scan` writes `.pitstop/scan-latest.json`
and `.pitstop/scan-latest.md`, and unsupported or skipped checks are reported as
skipped rather than clean.

## Case-study protocol

Case studies are useful only when someone else can reproduce them. Each study
should be a small file under `docs/case-studies/` (created when a real study is
available) containing:

1. Repository URL and exact commit SHA.
2. OpenPitStop version and the exact command(s) run.
3. Scope: files/lines measured and any excluded paths, stated up front.
4. What was found, including false positives and anything not detected that a
   reviewer would expect.
5. Ground truth: who labelled the result, how labels were chosen, and whether
   the labels were written before the tool ran.
6. Verdict: what the case demonstrates and what it cannot generalize to.
7. Raw output location or a link to a reproducible gist/artifact.

OpenPitStop's own maintenance cannot supply an independent human review or a
random sample of repositories by assertion. If those steps have not happened, the
study must say so and must not call itself a field study or independent audit.

## What is already automated

- Local fixture benchmark: `pitstop bench --strict` and `docs/benchmark.md`.
- Pinned external corpus: `npm run bench:external:strict` (requires network/clones).
- Scale and determinism: `npm run bench:scale`.
- MCP binary protocol smoke: `node scripts/mcp-smoke.mjs`.
- Release tag/version consistency: `node scripts/release-check.mjs vX.Y.Z`.
- Pack/install metadata: `npm run adoption:check`.
