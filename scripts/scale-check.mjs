import { compareScaleRuns, formatScaleResult, runScaleBench } from "../src/bench/scale.ts";

function argValue(name, fallback) {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const root = argValue("--root", "src");
const runs = Math.max(2, Number(argValue("--runs", "2")) || 2);
const budgetMs = Number(argValue("--budget-ms", "0")) || 0;
const json = process.argv.includes("--json");
const includeTypeAware = !process.argv.includes("--no-type-aware");

const results = [];
for (let i = 0; i < runs; i++) {
  results.push(await runScaleBench(root, { includeTypeAware }));
}

const baseline = results[0];
const differences = [];
for (let i = 1; i < results.length; i++) {
  const cmp = compareScaleRuns(baseline, results[i]);
  if (!cmp.ok) differences.push(`run ${i + 1} vs run 1: ${cmp.differences.join("; ")}`);
}

const totals = results.map((r) => r.totalMs).sort((a, b) => a - b);
const medianMs = totals[Math.floor(totals.length / 2)];
const budgetExceeded = budgetMs > 0 && medianMs > budgetMs;
const ok = differences.length === 0 && !budgetExceeded;

if (json) {
  console.log(JSON.stringify({ ok, runs: results.length, medianMs, budgetMs: budgetMs || undefined, differences, results }, null, 2));
} else {
  console.log(formatScaleResult(baseline));
  console.log(`runs: ${runs} · median total: ${medianMs.toFixed(1)}ms${budgetMs ? ` · budget: ${budgetMs}ms` : ""}`);
  if (differences.length) {
    console.log("DETERMINISM FAILED:");
    for (const d of differences) console.log(`  - ${d}`);
  } else {
    console.log("deterministic: yes (scope, counts and issue fingerprints match)");
  }
  if (budgetExceeded) console.log(`TIME BUDGET FAILED: ${medianMs.toFixed(1)}ms > ${budgetMs}ms`);
}

process.exitCode = ok ? 0 : 1;
