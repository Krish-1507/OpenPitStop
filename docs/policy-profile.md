# Policy profiles

A policy profile keeps a repository's gate thresholds in one reviewable file instead of
repeating flags in every CI job.

Location: `.pitstop/profile.json`. This file is unignored so it can be committed alongside
the repository; generated `.pitstop` artifacts stay ignored.

`pitstop scan` and `pitstop gate` load this file automatically when it exists. CLI flags
always win over profile values. Bare `--profile` at the end of the command forces the
default path; because it takes an optional value, prefer `--profile <path>` when another
positional argument follows.

## Example

```json
{
  "schemaVersion": 1,
  "gate": {
    "score": 70,
    "strict": true,
    "require": ["stack", "baseline"],
    "requireSignature": false
  },
  "scan": {
    "failOn": "high",
    "minScore": 65
  }
}
```

## Fields

All sections are optional, but `schemaVersion` must be `1`. Unknown keys are rejected so a
typo cannot silently disable a threshold.

### `gate`

| Field | Type | Effect |
|---|---|---|
| `score` | number `0-100` | Minimum verification score for `pitstop gate`. CLI `--score` overrides it. |
| `strict` | boolean | Treat insufficient evidence as a gate failure (`--strict`). |
| `require` | string array | Verification layers that must have passing evidence (for example `stack`, `baseline`, `acceptance`, `holdout`, `regression`, `security`). |
| `requireSignature` | boolean | Require a verifiable Ed25519 signature on the baseline seal (`--require-signature`). |

### `scan`

| Field | Type | Effect |
|---|---|---|
| `failOn` | `critical` \| `high` \| `medium` \| `low` \| `new` | Fail `pitstop scan` on confirmed active audit findings at or above this severity. `new` fails only on findings absent from the sealed baseline; without a baseline every active finding is new. CLI `--fail-on` overrides it. |
| `minScore` | number `0-100` | Fail `pitstop scan` when the structural audit score is below this value. CLI `--min-score` overrides it. |

## Commands

```bash
# Uses .pitstop/profile.json automatically when present.
pitstop gate .
pitstop scan . --json

# Explicit paths.
pitstop gate --profile .pitstop/profile.json .
pitstop gate --profile config/pitstop-policy.json .
pitstop scan --profile config/pitstop-policy.json .

# CLI flags override the profile for one run.
pitstop gate --score 60 .
pitstop scan --fail-on critical .
```

## Validation and limits

- Invalid JSON, a wrong `schemaVersion`, wrong types, out-of-range scores or unknown keys
  fail before the expensive check runs (exit code `2` for the CLI command), with the file
  path and field named in the error.
- Profiles configure thresholds; they do not add or remove findings and do not replace
  suppressions. Suppression expiry lives in `.pitstop/suppressions.json` and
  `.pitstop/audit-suppress.json`.
- `scan.failOn` applies to confirmed active audit findings. Gate layers and evidence
  requirements are described in [evidence semantics](explain.md) and
  [repository workflow](repo-discipline.md).
- A profile is local policy, not proof of quality. A passing gate still depends on the
  evidence the checks actually produced.
