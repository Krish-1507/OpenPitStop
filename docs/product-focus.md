# Product focus — ideas that keep every existing capability

OpenPitStop already has a wide surface: scan, deep audit, pen, verify, gate,
evidence, impact, map, plan, MCP, install and update. The goal here is not to cut
features. These are packaging and workflow investments that make the existing
capabilities easier to discover, trust and act on.

## Shipped in 1.16.0

### 1. One review packet per change

**Shipped as `pitstop review`:** compares the working tree (including untracked
files) against a base ref, runs the quick baseline, and writes a PR-ready
`.pitstop/review-latest.md` plus sealed `review-latest.json`. Findings on added or
modified lines are separated from changed-file findings, and the packet records
checks, risk, limits and the evidence digest. It does not run tests, build,
flakiness or the verification stack, and it is not itself a merge gate. See
[review packets](review.md).

**Why it preserves the feature set:** it is a read-only composition layer over
existing analyzers and evidence; no detector is removed or weakened. It gives
agents and reviewers one artifact instead of asking them to know every command.

### 2. Repository policy profiles

**Shipped as `.pitstop/profile.json`:** validated and auto-loaded by `pitstop scan`
and `pitstop gate`, with `--profile [path]` for an explicit path. Gate fields are
`score`, `strict`, `require` and `requireSignature`; scan fields are `failOn` and
`minScore`. CLI flags always win, and invalid JSON, wrong types, out-of-range
scores or unknown keys fail before the expensive check runs. See
[policy profiles](policy-profile.md).

**Why it preserves the feature set:** profiles configure thresholds only; they do
not hide findings, replace suppressions or weaken gate semantics. Every existing
check remains available.

## Still open

### 3. Guided fix loop from existing proof

**Idea:** turn existing static/dynamic/proof results into a ranked "next best
action" view: one finding, the smallest safe patch or test, the command to verify
it, and the expected evidence transition. `pitstop pen --fix` already writes repros
and patches; this surfaces the same workflow in interactive and MCP sessions.

**Why it preserves the feature set:** no finding is hidden; it adds ordering and
explanation on top of existing data and links back to the full report.

**First increment:** a read-only `pitstop next` that ranks open findings by
severity × confidence × reachability and prints the exact command for each.

## 4. Evidence timeline for a repository

**Idea:** an explicit timeline view over sealed `.pitstop` artifacts: what ran,
when, on which candidate, with which signature/verification state, and what
changed since the previous run (new/resolved risks, score drift, verification
transitions). `pen` already computes drift; this generalizes the presentation.

**Why it preserves the feature set:** it reads evidence and never rewrites it.
Tamper detection stays exactly as strict as today.

**First increment:** `pitstop timeline [--json]` listing sealed docs with their
seal/signature status and a compact diff against the previous entry.

## 5. Agent-native playbooks on top of MCP

**Idea:** ship documented MCP tool recipes and prompts for common loops — "triage
new scan findings", "verify this fix", "prepare a release gate", "review a diff" —
so agents call the existing tools in a consistent order and never treat an
`UNPROVEN` result as green.

**Why it preserves the feature set:** pure documentation and prompt templates over
existing MCP tools; no new trust claims and no hidden automation.

**First increment:** add recipe files under `docs/` and verify each recipe in the
existing MCP stdio smoke.

## Suggested order

1. Guided fix loop / next action (turns findings into a workflow).
2. Timeline (visibility into evidence history).
3. MCP playbooks (distribution multiplier once the above exist).

## Non-goals

- No removal of legacy commands or analyzers.
- No claim that a profile, packet or playbook is an independent audit.
- No weakening of `CHEAT`/`UNPROVEN` semantics to make output look cleaner.
- No fabricated case studies or field metrics; adoption evidence must be
  reproducible and attributable.
