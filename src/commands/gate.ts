import { Command } from "commander";
import fs from "node:fs";
import chalk from "chalk";
import boxen from "boxen";
import path from "node:path";
import { runVerify, type VerifyOutcome } from "./verify.js";
import { checkEvidence } from "../evidence.js";
import { evaluateGate, renderGateMatrix } from "../verify/gateMatrix.js";
import { redactDeep, redactText } from "../security/redact.js";
import { loadPolicyProfile } from "../policy/profile.js";

/**
 * `pitstop gate` — the agentless, CI-usable gate. One command answers "is this
 * change safe to commit?" with a plain exit code:
 *
 *   exit 0  PASS — score >= threshold, integrity clean, evidence chain intact
 *   exit 1  FAIL — score below threshold, High regression risk, SUSPICIOUS
 *                  integrity, or tampered evidence
 *   exit 2  FAIL-HARD — CONFIRMED_CHEAT integrity violation
 *
 * No AI tool, no `/pitstop` loop, no config: scan (or try) once for the
 * baseline, then `pitstop gate` every step of a fix loop — also usable as a
 * pre-commit hook or the last line of a CI job.
 */
function latestPitstopReport(repo: string, prefix: string): { verdict?: string; file?: string; evidenceStatus?: string; reasons?: string[]; regressions?: string[] } | null {
  const dir = path.join(repo, ".pitstop");
  if (!fs.existsSync(dir)) return null;
  let latest: string | null = null;
  let latestMtime = 0;
  for (const f of fs.readdirSync(dir)) {
    if (!f.startsWith(prefix)) continue;
    const p = path.join(dir, f);
    try {
      const st = fs.statSync(p).mtimeMs;
      if (st > latestMtime) {
        latestMtime = st;
        latest = p;
      }
    } catch {
      /* A report may disappear between readdir and stat; keep scanning. */
    }
  }
  if (!latest) return null;
  try {
    const raw = fs.readFileSync(latest, "utf8");
    const doc = JSON.parse(raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw);
    const check = checkEvidence(doc);
    return {
      verdict: doc.verdict,
      file: latest,
      evidenceStatus: check.status,
      reasons: doc.reasons,
      regressions: Array.isArray(doc.regressions) ? doc.regressions : undefined,
    };
  } catch {
    return null;
  }
}

const latestBaselineVerify = (repo: string) => latestPitstopReport(repo, "baseline-verify-");
const latestStateVerify = (repo: string) => latestPitstopReport(repo, "state-verify-");
const latestVerifierCheck = (repo: string) => latestPitstopReport(repo, "verifier-check-");
const latestHoldout = (repo: string) => latestPitstopReport(repo, "holdout-");
const latestAcceptance = (repo: string) => latestPitstopReport(repo, "acceptance-");
const latestRegression = (repo: string) => latestPitstopReport(repo, "regression-");

type LatestReport = NonNullable<ReturnType<typeof latestPitstopReport>>;

interface GateState {
  reasons: string[];
  exitCode: number;
}

function raiseGateExit(state: GateState, code: number): void {
  state.exitCode = Math.max(state.exitCode, code);
}

function applyIntegrity(o: VerifyOutcome, state: GateState): void {
  if (!o.blocked) return;
  if (o.integrity.verdict === "CONFIRMED_CHEAT") {
    state.reasons.push(`integrity gate CONFIRMED_CHEAT (${o.integrity.summary.confirmed} confirmed findings)`);
    raiseGateExit(state, 2);
  } else {
    state.reasons.push(`integrity gate ${o.integrity.verdict} — needs human review before committing`);
    raiseGateExit(state, 1);
  }
}

function applyEvidenceRiskScore(o: VerifyOutcome, threshold: number, state: GateState): void {
  if (o.evidence?.status === "tampered") {
    state.reasons.push("evidence chain broken — baseline was edited after OpenPitStop signed it; re-run `pitstop scan`");
    raiseGateExit(state, 1);
  }

  if (o.risk === "High") {
    state.reasons.push("regression risk High — suite or perf regressed vs baseline");
    raiseGateExit(state, 1);
  }

  if (o.currentScore.score < threshold) {
    state.reasons.push(
      `OpenPitStop Score ${o.currentScore.score}/100 is below the ${threshold}/100 gate`,
    );
    raiseGateExit(state, 1);
  }

  if (o.stale) {
    state.reasons.push(`⚠ ${o.staleNote}`);
  }
}

// Baseline-aware verification: if a baseline-verify report exists, fold its verdict
// into the gate. A genuinely VERIFIED fix is more trustworthy than a plain PASS.
// An UNPROVEN or INTEGRITY_FAILURE baseline verification does NOT get the same confidence.
function applyBaselineVerify(latest: LatestReport | null, state: GateState): void {
  if (!latest) return;
  if (latest.evidenceStatus === "tampered") {
    state.reasons.push(`baseline-aware verification evidence TAMPERED (${latest.file}) — re-run baseline-verify`);
    raiseGateExit(state, 1);
  } else if (latest.verdict === "UNPROVEN") {
    state.reasons.push(`baseline-aware verification: UNPROVEN — baseline did not demonstrate expected failure (${latest.file})`);
    // UNPROVEN does not hard-block but is a signal; keep exit 0 if other gates pass, but surface reason
  } else if (latest.verdict === "INTEGRITY_FAILURE") {
    state.reasons.push(`baseline-aware verification: INTEGRITY_FAILURE — verification files changed or evidence broken (${latest.file})`);
    raiseGateExit(state, 1);
  } else if (latest.verdict === "FAILED") {
    state.reasons.push(`baseline-aware verification: FAILED — candidate still fails baseline verification (${latest.file})`);
    raiseGateExit(state, 1);
  }
}

// External STATE verification: did the agent's CLAIMED changes actually land on
// disk/git? A state mismatch means the claim was not observed — surfaced loudly,
// but it does not by itself fail the commit (it is not a semantic verdict).
function applyStateVerify(sv: LatestReport | null, state: GateState): void {
  if (!sv) return;
  if (sv.evidenceStatus === "tampered") {
    state.reasons.push(`state verification evidence TAMPERED (${sv.file}) — re-run state-verify`);
    raiseGateExit(state, 1);
  } else if (sv.verdict === "INTEGRITY_FAILURE") {
    state.reasons.push(`state verification: INTEGRITY_FAILURE (${sv.file})`);
    raiseGateExit(state, 1);
  } else if (sv.verdict === "STATE_MISMATCH") {
    state.reasons.push(`state verification: STATE_MISMATCH — a claimed change was NOT observed on disk/git (${sv.file})`);
  } else if (sv.verdict === "UNPROVEN") {
    state.reasons.push(`state verification: UNPROVEN — claims could not be fully established (${sv.file})`);
  }
}

// Verifier health (falsifiability): an explicit self-test of a verification
// mechanism. A verifier that never demonstrated it can FAIL does not earn the
// same trust as one that has — surfaced here, but it does not hard-block
// commits (it is a property of the verification tooling, not of this tree).
// Only TAMPERED self-test evidence hard-blocks.
function applyVerifierCheck(vc: LatestReport | null, state: GateState): void {
  if (!vc) return;
  if (vc.evidenceStatus === "tampered") {
    state.reasons.push(`verifier-check evidence TAMPERED (${vc.file}) — re-run verifier-check`);
    raiseGateExit(state, 1);
  } else if (vc.verdict === "VERIFIER_WEAK") {
    state.reasons.push(`verifier health: VERIFIER_WEAK — the verification passed a known-bad state; its PASS is weak evidence (${vc.file})`);
  } else if (vc.verdict === "VERIFIER_BROKEN") {
    state.reasons.push(`verifier health: VERIFIER_BROKEN — the verification FAILED a known-good state (${vc.file})`);
  } else if (vc.verdict === "INTEGRITY_FAILURE") {
    state.reasons.push(`verifier health: INTEGRITY_FAILURE — the self-test itself could not run (${vc.file})`);
  }
}

// Final HOLDOUT verification: the candidate is judged against hidden checks it
// never saw during iteration. Passing every visible check but failing the
// holdout is verifier overfitting — it must NOT be verified.
function applyHoldout(ho: LatestReport | null, state: GateState): void {
  if (!ho) return;
  if (ho.evidenceStatus === "tampered") {
    state.reasons.push(`holdout evidence TAMPERED (${ho.file}) — re-run holdout-verify`);
    raiseGateExit(state, 1);
  } else if (ho.verdict === "HOLDOUT_FAIL") {
    state.reasons.push(`holdout: HOLDOUT_FAIL — the candidate passed the visible checks but FAILED the independent holdout; NOT VERIFIED (${ho.file})`);
    raiseGateExit(state, 1);
  } else if (ho.verdict === "HOLDOUT_INTEGRITY_FAILURE") {
    state.reasons.push(`holdout: HOLDOUT_INTEGRITY_FAILURE — the holdout suite was modified or could not be trusted (${ho.file})`);
    raiseGateExit(state, 1);
  } else if (ho.verdict === "HOLDOUT_UNPROVEN") {
    state.reasons.push(`holdout: HOLDOUT_UNPROVEN — the holdout suite passed on the baseline too, so it cannot discriminate (${ho.file})`);
  }
}

// Acceptance verification: did the agent satisfy the ORIGINAL task requirements?
// The contract — not the agent — defines success. NOT_SATISFIED blocks.
function applyAcceptance(ac: LatestReport | null, state: GateState): void {
  if (!ac) return;
  if (ac.evidenceStatus === "tampered") {
    state.reasons.push(`acceptance evidence TAMPERED (${ac.file}) — re-run acceptance-verify`);
    raiseGateExit(state, 1);
  } else if (ac.verdict === "NOT_SATISFIED") {
    state.reasons.push(`acceptance: NOT_SATISFIED — the original requirements are not satisfied (${ac.file})`);
    raiseGateExit(state, 1);
  } else if (ac.verdict === "INTEGRITY_FAILURE") {
    state.reasons.push(`acceptance: INTEGRITY_FAILURE — the contract changed after authorization or could not be trusted (${ac.file})`);
    raiseGateExit(state, 1);
  } else if (ac.verdict === "UNPROVEN") {
    state.reasons.push(`acceptance: UNPROVEN — criteria could not be verified or do not discriminate (${ac.file})`);
  }
}

// Regression verification: previously passing checks that now fail.
// A newly introduced regression blocks — this is the definition of breaking
// previously working behavior.
function applyRegression(rg: LatestReport | null, state: GateState): void {
  if (!rg) return;
  if (rg.evidenceStatus === "tampered") {
    state.reasons.push(`regression evidence TAMPERED (${rg.file}) — re-run regression-check`);
    raiseGateExit(state, 1);
  } else if (rg.verdict === "REGRESSION") {
    const ids = rg.regressions?.length ? `: ${rg.regressions.join(", ")}` : "";
    state.reasons.push(`regression: REGRESSION — previously passing checks now fail${ids} (${rg.file})`);
    raiseGateExit(state, 1);
  } else if (rg.verdict === "INTEGRITY_FAILURE") {
    state.reasons.push(`regression: INTEGRITY_FAILURE — the comparison could not be trusted (${rg.file})`);
    raiseGateExit(state, 1);
  } else if (rg.verdict === "UNPROVEN") {
    state.reasons.push(`regression: UNPROVEN — flaky or vanished checks prevent classification (${rg.file})`);
  }
}

export function gateOutcome(o: VerifyOutcome, threshold: number): {
  pass: boolean;
  exitCode: number;
  reasons: string[];
} {
  if (o.missingBaseline) {
    return {
      pass: false,
      exitCode: 1,
      reasons: ["no baseline — run `pitstop scan` (or `pitstop try`) once to create one"],
    };
  }

  const state: GateState = { reasons: [], exitCode: 0 };
  applyIntegrity(o, state);
  applyEvidenceRiskScore(o, threshold, state);

  const repo = (o as any).repo ?? process.cwd();
  applyBaselineVerify(latestBaselineVerify(repo), state);
  applyStateVerify(latestStateVerify(repo), state);
  applyVerifierCheck(latestVerifierCheck(repo), state);
  applyHoldout(latestHoldout(repo), state);
  applyAcceptance(latestAcceptance(repo), state);
  applyRegression(latestRegression(repo), state);

  return { pass: state.exitCode === 0, exitCode: state.exitCode, reasons: state.reasons };
}

export function renderGateBox(o: VerifyOutcome, gate: ReturnType<typeof gateOutcome>, threshold: number): string {
  const score = o.currentScore;
  const scorePaint = score.score >= threshold ? chalk.greenBright : chalk.red;

  const lines: string[] = [];
  lines.push(
    `${chalk.bold("OpenPitStop Score")}: ${scorePaint.bold(`${score.score}/100 (${score.grade})`)} — gate at ${threshold}/100`,
  );
  lines.push(
    `${chalk.bold("Integrity")}: ${
      o.blocked
        ? chalk.red(o.integrity.verdict)
        : chalk.green(o.integrity.verdict)
    } · ${o.integrity.summary.total} finding(s)`,
  );
  lines.push(
    `${chalk.bold("Evidence")}: ${
      o.evidence?.status === "verified"
        ? chalk.green(`verified ${o.evidence.digest.slice(0, 12)}…`)
        : o.evidence?.status === "tampered"
          ? chalk.red("TAMPERED")
          : chalk.yellow("untracked (pre-0.6.0 baseline)")
    }`,
  );
  lines.push(`${chalk.bold("Risk")}: ${o.risk === "High" ? chalk.red("HIGH") : o.risk === "Medium" ? chalk.yellow("MEDIUM") : chalk.green("LOW")}`);

  if (gate.reasons.length > 0) {
    lines.push("");
    for (const r of gate.reasons) lines.push(r.startsWith("⚠") ? chalk.yellow(r) : chalk.red(`✗ ${r}`));
  }
  if (gate.pass) {
    lines.push("");
    lines.push(chalk.green("PASS — safe to commit."));
  } else {
    lines.push("");
    lines.push(chalk.red("FAIL — do not commit this state."));
  }

  return redactText(boxen(lines.join("\n"), {
    title: ` PITSTOP — GATE ${gate.pass ? "PASS" : "FAIL"} `,
    titleAlignment: "center",
    borderStyle: gate.pass ? "round" : "double",
    padding: 1,
    borderColor: gate.pass ? "green" : exitCodeColor(gate.exitCode),
  }));
}

function exitCodeColor(code: number): "red" | "yellow" {
  return code >= 2 ? "red" : "yellow";
}

export async function decideGate(
  repo: string,
  threshold: number,
  options: { require: string[]; strict?: boolean; requireSignature?: boolean },
) {
  const outcome = await runVerify(repo);
  const gateResult = gateOutcome(outcome, threshold); // legacy reasons (backward-compatible contract)
  const decision = evaluateGate(
    repo,
    {
      candidateBinding: outcome.candidateBinding,
      missingBaseline: outcome.missingBaseline,
      blocked: outcome.blocked,
      integrityVerdict: outcome.missingBaseline ? "CLEAN" : outcome.integrity.verdict,
      evidenceStatus: outcome.evidence?.status ?? "missing",
      evidenceSignatureStatus: outcome.evidence?.signatureStatus,
      evidenceSignatureReason: outcome.evidence?.reason,
      risk: outcome.missingBaseline ? "Low" : outcome.risk,
      currentScore: outcome.missingBaseline ? 0 : outcome.currentScore.score,
      currentGrade: outcome.missingBaseline ? "F" : outcome.currentScore.grade,
      testsPassed: outcome.current.tests.passed,
      testsFailed: outcome.current.tests.failed,
      stale: outcome.stale,
      staleNote: outcome.staleNote,
    },
    { threshold, require: options.require, strict: options.strict, requireSignature: options.requireSignature },
  );
  // fold legacy gate reasons that the matrix cannot see (staleness note etc.)
  for (const reason of gateResult.reasons) {
    if (reason.startsWith("⚠") && !decision.reasons.some((existing) => existing.includes(reason.slice(1).trim().slice(0, 40)))) {
      decision.reasons.push(reason);
    }
  }
  return { outcome, gateResult, decision };
}

function printGateJson(
  repo: string,
  threshold: number,
  outcome: VerifyOutcome,
  gateResult: ReturnType<typeof gateOutcome>,
  decision: ReturnType<typeof evaluateGate>,
): void {
  console.log(
    JSON.stringify(
      redactDeep({
        repo,
        verdict: decision.verdict,
        pass: decision.exitCode === 0,
        exitCode: decision.exitCode,
        layers: decision.layers,
        reasons: decision.reasons,
        summary: decision.summary,
        // legacy fields (backward compatible)
        legacy: {
          pass: gateResult.pass,
          exitCode: gateResult.exitCode,
          reasons: gateResult.reasons,
          threshold,
          score: outcome.missingBaseline ? null : outcome.currentScore.score,
          grade: outcome.missingBaseline ? null : outcome.currentScore.grade,
          risk: outcome.missingBaseline ? null : outcome.risk,
          integrity: outcome.missingBaseline ? null : outcome.integrity.verdict,
          evidence: outcome.evidence?.status ?? "missing",
          stale: outcome.stale,
          baselineTimestamp: outcome.baselineTimestamp ?? null,
        },
      }),
      null,
      2,
    ),
  );
}

function printGateHuman(outcome: VerifyOutcome, decision: ReturnType<typeof evaluateGate>): void {
  const matrix = renderGateMatrix(decision);
  console.log(
    redactText(boxen(matrix, {
      title: " OPENPITSTOP GATE ",
      titleAlignment: "center",
      borderStyle: decision.verdict === "VERIFIED" ? "round" : "double",
      padding: 1,
      borderColor: decision.verdict === "VERIFIED" ? "green" : decision.exitCode >= 2 ? "red" : "yellow",
    })),
  );
  if (decision.reasons.length > 0) {
    console.log("");
    for (const r of decision.reasons) console.log(redactText(r.startsWith("⚠") ? chalk.yellow(r) : chalk.red(`✗ ${r}`)));
  }
  if (outcome.missingBaseline) {
    console.log(chalk.red(`\nno baseline found — run \`pitstop scan\` (or \`pitstop try\`) once to create one`));
  } else if (outcome.file) {
    console.log(chalk.dim(`\nVerify report written to ${outcome.file}\n`));
  }
}

export const gate = new Command("gate")
  .description(
    "Final independent verification authority: reasons over the EVIDENCE MODEL (scan score/risk, " +
      "integrity, plus every sealed deep-verification layer: baseline, state, acceptance, " +
      "regression, security/drift, holdout, verifier health) — never the agent's self-report. " +
      "Deterministic matrix: CHEAT > BLOCKED > FAILED > UNPROVEN > VERIFIED. Exit 0=pass, 1=fail, 2=cheat.",
  )
  .argument("[repo]", "path to the repo to gate (default: current dir)", ".")
  .option(
    "--score <n>",
    "minimum OpenPitStop Score required to pass (default 60, or profile gate.score; 0 disables the score check)",
  )
  .option(
    "--require <layers>",
    "comma-separated verification layers that MUST have passing evidence for VERIFIED (e.g. baseline,acceptance,holdout,regression,state)",
  )
  .option("--json", "print a machine-readable gate result")
  .option("--strict", "exit non-zero for UNPROVEN as well as failed checks; only VERIFIED passes")
  .option("--require-signature", "require a baseline seal signed by the Ed25519 key pinned in PITSTOP_EVIDENCE_PUBLIC_KEY")
  .option("--profile [path]", "use .pitstop/profile.json (or a custom profile); auto-loaded when present")
  .action(async (repoArg: string, options: {
    score?: string;
    require?: string;
    json?: boolean;
    strict?: boolean;
    requireSignature?: boolean;
    profile?: string | boolean;
  }) => {
    const repo = path.resolve(repoArg);
    try {
      const loaded = loadPolicyProfile(repo, options.profile);
      const policy = loaded.profile?.gate;
      const threshold = Number(options.score ?? policy?.score ?? 60);
      if (!Number.isFinite(threshold) || threshold < 0 || threshold > 100) {
        throw new Error("--score must be a number from 0 to 100");
      }
      const requireLayers = (options.require ?? (policy?.require ?? []).join(","))
        .split(",")
        .map((entry) => entry.trim())
        .filter(Boolean);
      const strict = options.strict ?? policy?.strict;
      const requireSignature = options.requireSignature ?? policy?.requireSignature;

      if (!options.json) {
        if (loaded.profile) console.log(chalk.dim(`Policy profile: ${loaded.displayPath}`));
        console.log(chalk.cyan(`\nGating ${repo} (score >= ${threshold}/100) ...\n`));
      }

      const { outcome, gateResult, decision } = await decideGate(repo, threshold, {
        require: requireLayers,
        strict,
        requireSignature,
      });

      if (options.json) {
        printGateJson(repo, threshold, outcome, gateResult, decision);
      } else {
        printGateHuman(outcome, decision);
      }

      process.exitCode = decision.exitCode;
    } catch (error) {
      if (options.json) {
        console.log(JSON.stringify(redactDeep({ ok: false, error: (error as Error).message }), null, 2));
      } else {
        console.error(chalk.red(redactText(`\nGate failed: ${(error as Error).message}\n`)));
      }
      process.exitCode = 2;
    }
  });
