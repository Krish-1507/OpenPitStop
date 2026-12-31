# Review a change packet

`pitstop review` is the fast, diff-scoped companion to `pitstop check`. It compares the
current working tree against a base ref, runs the quick baseline, and writes a PR-ready
Markdown packet plus a sealed JSON packet.

```bash
pitstop review                    # working tree vs HEAD
pitstop review origin/main        # working tree vs origin/main
pitstop review --base origin/main .
pitstop review --json             # machine-readable packet on stdout
```

The first argument is treated as a repository path when it is an existing directory;
otherwise it is treated as the base ref and the current directory is the repository. Use
`--base <ref>` when you want to be explicit.

## What it reads

- staged and unstaged tracked changes against the base ref;
- untracked files (as added files) so a review does not miss new code;
- the zero-context diff hunks, used only to mark findings on added or modified lines;
- `pitstop check quick` findings with the complete ranked list requested for the packet.

It does **not** run tests, build, flakiness checks or the verification stack. Those belong
to `pitstop check deep`, `pitstop check ship` and `pitstop verify-stack`.

## Output

Each run writes under `.pitstop/`:

- `review-<timestamp>.json` and `review-latest.json`: redacted, sealed evidence;
- `review-<timestamp>.md` and `review-latest.md`: readable PR comment packet.

The Markdown packet includes the evidence digest from the sealed JSON. The JSON packet
contains `diff.files`, `findings.items`, `checks`, `risk`, `limits`, `artifacts` and
`evidencePath`.

## Risk levels

| Level | Meaning |
|---|---|
| `high` | At least one critical/high finding sits on an added or modified line. |
| `medium` | A finding sits on a changed line, or a critical/high finding is in a changed file but not on a modified line. |
| `low` | Changed-file findings are lower severity and not on modified lines, or no changed-file findings were reported. |
| `unknown` | No changed-file findings, but a security check was skipped; absence of findings is not evidence of safety. |
| `none` | No changed files in the working tree against the base ref. |

A changed-file finding on an untouched line may be pre-existing. The packet labels it
that way instead of claiming the change introduced it. To prove whether a finding is new,
compare against a sealed baseline (for example `pitstop scan --fail-on new` in CI).

## Limits

- Findings are attributed by file and line overlap with the current diff; this is not
  dataflow or blame analysis.
- Findings outside changed files are counted as omitted and are not included. Run
  `pitstop check deep .` or `pitstop scan .` for the full repository baseline.
- Quick static checks are pattern-based and language-limited; see
  [language support and the analysis boundary](languages.md).
- The review command reports a risk level and recommendation. It is not itself a merge
  gate; use `pitstop gate` or a CI policy for a pass/fail decision.
