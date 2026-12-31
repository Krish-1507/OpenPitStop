import { Command } from "commander";
import chalk from "chalk";
import path from "node:path";
import { externalFailures, renderExternalMarkdown, renderExternalReport, runExternalBench } from "../bench/external.js";
import { redactDeep, redactText } from "../security/redact.js";

/**
 * `pitstop bench-external` - measure the analyzer against pinned third-party
 * repositories with human-adjudicated labels. Nothing here is self-authored:
 * the code and the expected bugs come from outside OpenPitStop, and an
 * unmatched scoped finding counts as a false positive.
 */
export const benchExternal = new Command("bench-external")
  .description(
    "Measure the static security check against pinned external repositories with human-adjudicated " +
      "labels. Reports real precision and recall for those commits, and refuses to scan a different " +
      "checkout than the pinned one.",
  )
  .argument("[dir]", "external benchmark directory (corpus.json + pinned repos)", "bench/external")
  .option("--json", "machine-readable report")
  .option("--markdown", "publishable markdown tables")
  .option("--offline", "use only cached checkouts; do not clone or fetch")
  .option("--cache <dir>", "checkout cache directory (default: OS temp dir)")
  .option("--filter <text>", "only repos whose id or title contains this text")
  .option("--strict", "exit non-zero when a label is missed or a finding is unmatched")
  .option("--no-taint", "measure the pattern rules alone, without the interprocedural dataflow pass")
  .action(
    async (
      dir: string,
      opts: {
        json?: boolean;
        markdown?: boolean;
        offline?: boolean;
        cache?: string;
        filter?: string;
        strict?: boolean;
        taint?: boolean;
      },
    ) => {
      let report;
      try {
        report = await runExternalBench(path.resolve(dir), {
          offline: opts.offline,
          cacheDir: opts.cache,
          filter: opts.filter,
          interproceduralTaint: opts.taint !== false,
        });
      } catch (error) {
        console.log(chalk.red("could not run the external benchmark: " + (error as Error).message));
        process.exitCode = 1;
        return;
      }
      if (opts.json) {
        console.log(JSON.stringify(redactDeep(report), null, 2));
      } else if (opts.markdown) {
        console.log(redactText(renderExternalMarkdown(report)));
      } else {
        console.log(redactText(renderExternalReport(report)));
      }
      const failures = externalFailures(report);
      if (failures.length) {
        const message = "measured gaps: " + failures.join(", ") + "\n";
        if (opts.json) process.stderr.write(message);
        else console.log(chalk.yellow("\n" + message.trimEnd()));
        if (opts.strict) process.exitCode = 1;
      }
    },
  );
