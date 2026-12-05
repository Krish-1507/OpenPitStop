#!/usr/bin/env node
import { Command } from "commander";
import fs from "node:fs";
import chalk from "chalk";
import { install } from "./commands/install.js";
import { scan } from "./commands/scan.js";
import { verify } from "./commands/verify.js";
import { memory } from "./commands/memory.js";
import { report } from "./commands/report.js";
import { demo } from "./commands/demo.js";
import { ci } from "./commands/ci.js";
import { reproCmd } from "./commands/repro.js";
import { integrity } from "./commands/integrity.js";
import { inspect } from "./commands/inspect.js";
import { trends } from "./commands/trends.js";
import { doctor } from "./commands/doctor.js";
import { prompt } from "./commands/prompt.js";
import { try_ } from "./commands/try.js";
import { gate } from "./commands/gate.js";
import { share } from "./commands/share.js";
import { digest } from "./commands/digest.js";
import { honesty } from "./commands/honesty.js";
import { pen } from "./commands/pen.js";
import { readyCheckCmd } from "./commands/readyCheck.js";
import { budgetCmd } from "./commands/budget.js";
import { watch } from "./commands/watch.js";
import { drive } from "./commands/drive.js";
import { testCmd } from "./commands/test.js";
import { nextCmd } from "./commands/next.js";
import { fix } from "./commands/fix.js";
import { askCmd } from "./commands/ask.js";
import { baselineVerify } from "./commands/baselineVerify.js";
import { stateVerify } from "./commands/stateVerify.js";
import { verifierCheck } from "./commands/verifierCheck.js";
import { holdoutVerify } from "./commands/holdoutVerify.js";
import { acceptanceVerify } from "./commands/acceptanceVerify.js";
import { regressionCheck } from "./commands/regressionCheck.js";
import { explain } from "./commands/explain.js";
import { understand } from "./commands/understand.js";
import { audit } from "./commands/audit.js";
import { plan } from "./commands/plan.js";
import { architectureCheck } from "./commands/architectureCheck.js";
import { verifyStack } from "./commands/verifyStack.js";
import { flow } from "./commands/flow.js";
import { guidedFirstRun } from "./firstRun.js";
import { check } from "./commands/check.js";
import { suppress } from "./commands/suppress.js";
import { languages } from "./commands/languages.js";
import { map } from "./commands/map.js";
import { impact } from "./commands/impact.js";
import { bench } from "./commands/bench.js";
import { benchExternal } from "./commands/benchExternal.js";
import { mcp } from "./commands/mcp.js";
import { update } from "./commands/update.js";
import { evidenceKeygen } from "./commands/evidenceKeygen.js";
import { rewriteNaturalLanguageArgs } from "./intent.js";

/**
 * Last line of defense: a crash is a bug report, not a stack dump on someone's
 * terminal. Friendly one-liner + hint by default; PITSTOP_DEBUG=1 keeps the
 * full stack for the issue you file.
 */
function friendlyCrash(kind: string, err: unknown): void {
  const message = err instanceof Error ? err.message : String(err);
  if (process.env.PITSTOP_DEBUG) {
    console.error(`\n[openpitstop] ${kind} (PITSTOP_DEBUG=1):`);
    console.error(err instanceof Error ? err.stack ?? message : message);
  } else {
    console.error(
      chalk.red(`\nOpenPitStop hit an unexpected ${kind}: ${message}`) +
        "\n" +
        chalk.dim(
          "This is a bug, not your fault. Please report it at " +
            "https://github.com/Krish-1507/OpenPitStop/issues and paste the output of:\n" +
            "  PITSTOP_DEBUG=1 openpitstop <the command you ran>\n" +
            "Every command leaves a sealed report in .pitstop/ — that's evidence, keep it.",
        ),
    );
  }
}

function fatal(kind: string, err: unknown): void {
  friendlyCrash(kind, err);
  // 4 is reserved for an internal crash; 2 is a usage error; 1 is a gate fail.
  // Exit immediately: a lingering spinner or child process can otherwise keep
  // the event loop alive and turn a crash into a hung CI job.
  process.exit(4);
}
process.on("uncaughtException", (err) => fatal("crash", err));
process.on("unhandledRejection", (err) => fatal("error", err));

function readVersion(): string {
  try {
    const pkg = JSON.parse(
      fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"),
    ) as { version?: string };
    return pkg.version ?? "0.0.0";
  } catch {
    return "0.0.0";
  }
}

const program = new Command();

program
  .name("pitstop")
  .description("Repo-aware engineering and security verification for coding agents. Run `pitstop` for the guided start.")
  .version(readVersion())
  .option("--setup", "repeat the guided first-run setup instead of showing the returning-user menu")
  .option(
    "-y, --yes",
    "approve an otherwise-confirmed action: preselect agents for bare `pitstop` (still previews), or permit `audit --apply` to edit only its isolated worktree",
  )
  .option("--no-input", "never prompt, even on a terminal")
  .option("--skip-onboarding", "skip the guided flow and exit; useful in scripts that only use named commands")
  .addHelpText(
    "before",
    [
      "",
      chalk.bold("Start here"),
      "  pitstop                 guided setup or returning-user menu",
      "  pitstop try .           zero-setup static check with a real baseline",
      "  pitstop check quick .   fast static pass",
      "  pitstop scan .          full repository scan and sealed evidence",
      "",
      chalk.bold("Verify a change"),
      "  pitstop check ship .    typecheck, lint, tests, strict release gate",
      "  pitstop gate .          independent evidence gate (exit 0/1/2)",
      "  pitstop verify .        re-run tests and compare the sealed baseline",
      "",
      chalk.bold("Integrate"),
      "  pitstop mcp             JSON-RPC stdio server for any coding agent",
      "  pitstop install         slash commands for Claude, Cursor, Codex, ...",
      "",
    ].join("\n"),
  )
  .action((opts: { setup?: boolean; yes?: boolean; input?: boolean; skipOnboarding?: boolean }) =>
    guidedFirstRun(opts),
  );

program.addCommand(check);
program.addCommand(audit);
program.addCommand(suppress);
program.addCommand(languages);
program.addCommand(map);
program.addCommand(impact);
program.addCommand(bench);
program.addCommand(benchExternal);
program.addCommand(mcp);

program.addCommand(install);
program.addCommand(scan);
program.addCommand(update);
program.addCommand(evidenceKeygen);
program.addCommand(verify);
program.addCommand(memory);
program.addCommand(report);
program.addCommand(demo);
program.addCommand(ci);
program.addCommand(reproCmd);
program.addCommand(integrity);
program.addCommand(inspect);
program.addCommand(trends);
program.addCommand(doctor);
program.addCommand(prompt);
program.addCommand(try_);
program.addCommand(gate);
program.addCommand(share);
program.addCommand(digest);
program.addCommand(honesty);
program.addCommand(pen);
program.addCommand(readyCheckCmd);
program.addCommand(budgetCmd);
program.addCommand(watch);
program.addCommand(drive);
program.addCommand(testCmd);
program.addCommand(nextCmd);
program.addCommand(fix);
program.addCommand(askCmd);
program.addCommand(baselineVerify);
program.addCommand(stateVerify);
program.addCommand(verifierCheck);
program.addCommand(holdoutVerify);
program.addCommand(acceptanceVerify);
program.addCommand(regressionCheck);
program.addCommand(explain);
program.addCommand(understand);
program.addCommand(plan);
program.addCommand(architectureCheck);
program.addCommand(verifyStack);
program.addCommand(flow);

const knownCommands = new Set(
  program.commands.flatMap((command) => [command.name(), ...command.aliases()]),
);
program.exitOverride();
program.parseAsync(
  [process.argv[0], process.argv[1], ...rewriteNaturalLanguageArgs(process.argv.slice(2), knownCommands)],
).catch((err: any) => {
  const code = typeof err?.code === "string" ? err.code : "";
  if (code === "commander.helpDisplayed" || code === "commander.version") return;
  if (code.startsWith("commander.")) {
    // Commander already printed the usage message; do not dress a typo as a crash.
    process.exitCode = 2;
    return;
  }
  friendlyCrash("error", err);
  process.exitCode = 4;
});
