export function fakeOutcome(repo: string): any {
  return {
    repo,
    missingBaseline: false,
    stale: false,
    risk: "Low",
    blocked: false,
    integrity: { verdict: "CLEAN", findings: [], summary: { confirmed: 0, suspicious: 0, total: 0 } },
    evidence: { status: "verified", digest: "x" },
    current: { tests: { total: 1, passed: 1, failed: 0, durationMs: 1 }, perf: {}, securityCount: 0, duplicationCount: 0 },
    baseline: { tests: { total: 1, passed: 1, failed: 0, durationMs: 1 }, perf: {}, securityCount: 0, duplicationCount: 0 },
    deltas: {},
    baselineScore: { score: 100, grade: "A", categories: [], analyzed: 1, total: 1 },
    currentScore: { score: 100, grade: "A", categories: [], analyzed: 1, total: 1 },
    scoreDelta: 0,
    exitCode: 0,
  };
}
