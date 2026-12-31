# Product focus — ideas that keep every existing capability

OpenPitStop already has a wide surface: scan, deep audit, pen, verify, gate,
evidence, impact, map, plan, MCP, install and update. The goal here is not to cut
features. These are packaging and workflow investments that make the existing
capabilities easier to discover, trust and act on.

## 1. One review packet per change

**Idea:** `pitstop packet` (or `pitstop review --packet`) writes one self-contained
Markdown + JSON handoff for a diff or commit range: changed files, impact graph,
affected routes and tests, check commands and results, pen findings with runtime
proof status, evidence seal details, unresolved risks and the exact next command.

**Why it preserves the feature set:** it is a read-only composition layer over
existing analyzers and evidence; no detector is removed or weakened. It gives
agents and reviewers one artifact instead of asking them to know every command.

**First increment:** add a renderer that reads existing `.pitstop` evidence and a
diff, with a `--json` twin. Reuse existing impact/plan data rather than building a
new graph.

## 2. Repository policy profiles

**Idea:** let a repo declare a small checked-in profile (`.pitstop/profile.json`)
that selects thresholds, required layers, paths to exclude, signature
requirements and severity gates for `ship`, `gate` and CI. Provide a `--profile`
flag and a `pitstop profile validate` command.

**Why it preserves the feature set:** profiles are defaults, not a replacement for
CLI flags; explicit flags still win. Every existing check remains available and
the profile is sealed into evidence so gate decisions are reproducible.

**First increment:** validate and apply profile defaults in `check ship` and
`gate`, with an explicit error on unknown keys.

## 3. Guided fix loop from existing proof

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

1. Policy profiles (highest leverage for CI and teams; smallest new surface).
2. Review packet (makes existing breadth understandable in one artifact).
3. Guided fix loop / next action (turns findings into a workflow).
4. Timeline (visibility into evidence history).
5. MCP playbooks (distribution multiplier once the above exist).

## Non-goals

- No removal of legacy commands or analyzers.
- No claim that a profile, packet or playbook is an independent audit.
- No weakening of `CHEAT`/`UNPROVEN` semantics to make output look cleaner.
- No fabricated case studies or field metrics; adoption evidence must be
  reproducible and attributable.
