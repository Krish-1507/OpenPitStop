import { analyzeDependencyGraph } from "./dependencyGraph.js";
import { analyzeSecurity } from "./security.js";
import { analyzeDuplication } from "./duplication.js";
import { analyzeTests } from "./tests.js";
import { analyzePerf } from "./perf.js";
import { analyzeAccessibility } from "./accessibility.js";
import { analyzeReliability } from "./reliability.js";
import { analyzeDevex } from "./devex.js";
import { detectLanguage } from "./util.js";
import { analyzeLanguages } from "../languages/index.js";
import type { ScanResult } from "./types.js";

export interface AnalyzerOptions {
  /** How many sequential suite runs the flaky detector performs (default 2). */
  reliabilityRuns?: number;
}

/**
 * Run every analyzer. Security and the build measurement can overlap static
 * work, but tests and the reliability pass are deliberately sequenced after the
 * build: a test suite that reads `dist/` must not race the build that rewrites
 * it, and two copies of the same suite must not race each other (or a fixed
 * test port). The reliability pass reuses the measured suite duration to avoid
 * running a slow suite a second time.
 */
export async function runAllAnalyzers(
  repo: string,
  opts: AnalyzerOptions = {},
): Promise<ScanResult> {
  const [security, perf, languageAnalysis] = await Promise.all([
    analyzeSecurity(repo),
    analyzePerf(repo),
    analyzeLanguages(repo),
  ]);
  const tests = await analyzeTests(repo);
  const reliability = await analyzeReliability(repo, {
    runs: opts.reliabilityRuns,
    ...(tests.durationMs > 0 ? { knownSuiteDurationMs: tests.durationMs } : {}),
  });
  return {
    timestamp: new Date().toISOString(),
    repo,
    language: detectLanguage(repo),
    dependencyGraph: analyzeDependencyGraph(repo),
    security,
    duplication: analyzeDuplication(repo),
    tests,
    perf,
    accessibility: analyzeAccessibility(repo),
    reliability,
    devex: analyzeDevex(repo),
    languageAnalysis,
    clusters: [],
  };
}
