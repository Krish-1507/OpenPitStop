/** The common contract shared by built-in analyzers and external scanners. */
export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info" | "warning" | "unknown";
export type FindingConfidence = "proven" | "indicated" | "heuristic" | "unknown";
export type VerificationStatus = "verified" | "failed" | "blocked" | "unproven" | "cheat";
export type Reachability = "reachable" | "unreachable" | "unknown";

/** Deterministic triage score. It is prioritization, not an exploitability proof. */
export interface FindingRisk {
  score: number;
  level: "critical" | "high" | "medium" | "low" | "info";
  reachable: boolean;
  reasons: string[];
}

export interface FindingEvidence {
  kind: "static-match" | "scanner-result" | "runtime-observation" | "dependency-advisory";
  summary: string;
  file?: string;
  line?: number;
  reference?: string;
}

/**
 * Versioned, scanner-independent vulnerability/finding format.
 *
 * Legacy `type`, `description` and `fix` remain on ScanIssue for compatibility;
 * all persisted issues are enriched with these fields before a scan is sealed.
 */
export interface Finding {
  schemaVersion: 1;
  id: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  category: string;
  file?: string;
  line?: number;
  sourceTool: string;
  evidence: FindingEvidence[];
  reachability: Reachability;
  impact: string;
  reproduction: string;
  suggestedFix: string;
  verificationStatus: VerificationStatus;
  verification: string;
  references: string[];
  /** Present when a scan could correlate the finding with its repository context. */
  risk?: FindingRisk;
  /** Changes when the finding's rule, location or underlying code line changes. */
  fingerprint: string;
}
