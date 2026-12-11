// The data contract between Sentinel's stages. Each stage, a person or an
// agent, reads and writes these structures, never free text. See
// ../../../spec/sentinel.md, "Data contract".
//
//   Vulnerability Researcher  → Hypothesis
//   Attack Generator          → AttackScenario
//   Transaction Builder +
//   Security Verifier         → Execution        (lab.ts / scenarios.ts today)
//   Remediation & Regression  → Remediation, Regression
//   Security Report           → SecurityReport   (report.ts, deterministic)
//
// Bump SCHEMA_VERSION on any breaking change to these types.

export const SCHEMA_VERSION = "sentinel-report/1";

/** The four vulnerability classes Sentinel investigates. */
export type Category =
  | "datum-hijacking"
  | "missing-utxo-auth"
  | "double-satisfaction"
  | "unchecked-inputs";

export const CATEGORY_NAMES: Record<Category, string> = {
  "datum-hijacking": "Datum Hijacking",
  "missing-utxo-auth": "Missing UTxO Authentication",
  "double-satisfaction": "Double Satisfaction",
  "unchecked-inputs": "Unchecked Inputs",
};

/** Confirmed only when an executed transaction broke the stated property. */
export type Verdict = "Confirmed" | "Rejected" | "Inconclusive" | "Execution Error";

export type Variant = "vulnerable" | "fixed";

/** A span of a validator's source, resolved to lines. Paths are repo-relative. */
export type CodeLocation = {
  file: string;
  startLine: number;
  endLine: number;
  excerpt: string;
};

/** Agent 1 output: a suspected weakness, located in the code. */
export type Hypothesis = {
  id: string;
  category: Category;
  /** Blueprint validator name, e.g. "vulnerable/datum_hijacking". */
  validator: string;
  location: CodeLocation;
  explanation: string;
  /** What must hold for the attack to be attempted. */
  conditions: string[];
  /** Who produced it: the hand-written catalog or the Researcher agent. */
  origin?: "catalog" | "researcher";
  /** The Researcher's own confidence; a hypothesis is never a finding until executed. */
  confidence?: "low" | "medium" | "high";
};

/** Agent 2 output: how to try to exploit a hypothesis. */
export type AttackScenario = {
  id: string;
  hypothesisId: string;
  category: Category;
  title: string;
  description: string;
  /** The security property the attack tries to break. */
  property: string;
  /** Script UTxOs the attack spends at once (>1: a multi-UTxO attack). */
  scriptInputs: number;
  inputs: string[];
  outputs: string[];
  datum: string;
  redeemer: string;
  /** The transactions, in order, as built by the Transaction Builder. */
  transactions: string[];
};

/** Severity of a Confirmed finding, with the reason for the level. */
export type Severity = {
  level: "critical" | "high" | "medium" | "low";
  justification: string;
};

export type Impact = {
  property: string;
  assetsAtRisk: string;
  consequences: string;
};

/** Agents 3 + 4 output: one scenario executed against one validator. */
export type Execution = {
  scenarioId: string;
  variant: Variant;
  scriptHash: string;
  verdict: Verdict;
  expected: string;
  observed: string;
  /** The honest transaction that had to succeed first for the verdict to count. */
  controlTx?: string;
  setupTxs: string[];
  attackTxs: string[];
};

/** Agent 5 output: the proposed fix. A suggestion to review, never auto-applied. */
export type Remediation = {
  cause: string;
  changes: string[];
  recommendation: string;
  /** Where the fix lives in the corrected validator. */
  fixedValidator: string;
  fixedLocation: CodeLocation;
};

/** Agent 5 output: the attack replayed against the fix. */
export type Regression = {
  original: Verdict;
  fixed: Verdict;
  /** Honest transactions on the fixed validator that still succeed. */
  honestPathStillWorks: boolean;
  regressions: string[];
};

/** Where and how a set of executions ran. */
export type RunInfo = {
  executedAt: string;
  environment: string;
  evaluator: string;
  /** Git commit of the code that ran, when the run recorded it. */
  commit?: string;
  dirty?: boolean;
};

/** One vulnerability, end to end: sections 4.1–4.7 of the report. */
export type ReportFinding = {
  id: string;
  title: string;
  category: Category;
  identification: {
    validator: string;
    scriptHash: string;
    sourceFile: string;
    sourceSha256: string;
  };
  hypothesis: Hypothesis;
  severity: Severity;
  scenario: AttackScenario;
  impact: Impact;
  evidence: { original: Execution; fixed?: Execution };
  remediation: Remediation;
  regression: Regression;
};

/** An attack against a production validator (no vulnerable twin). */
export type AuditCheck = {
  id: string;
  title: string;
  category?: Category;
  validator: string;
  property: string;
  execution: Execution;
};

export type SecurityReport = {
  schema: typeof SCHEMA_VERSION;
  project: string;
  generatedAt: string;
  /** Git commit of the source the locations and hashes were read from. */
  sourceCommit: string;
  run: RunInfo;
  reproduce: string[];
  summary: { confirmed: number; fixedRejected: number; auditRejected: number; auditTotal: number };
  findings: ReportFinding[];
  audit: AuditCheck[];
  /** How the audit section is titled; the default is the UTXORA vesting audit. */
  auditSection?: { title: string; intro: string; summaryLabel: string };
  /** Anything else the reader must know about how the findings were produced. */
  notes?: string[];
};
