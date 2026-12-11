// The Security Report: a deterministic merge of a run's execution evidence with
// the attack library (./catalog.ts), as JSON (./model.ts SecurityReport) and
// Markdown. No AI here: every claim is either catalog content or evidence.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { type Anchor, AUDIT_CATEGORIES, CATALOG, type CatalogEntry } from "./catalog.js";
import {
  CATEGORY_NAMES,
  type CodeLocation,
  type Execution,
  type ReportFinding,
  type RunInfo,
  SCHEMA_VERSION,
  type SecurityReport,
  type Variant,
  type Verdict,
} from "./model.js";

/** One result as `just sentinel` writes it (../../reports/sentinel/lab-results.json). */
export type RawResult = {
  id: string;
  title: string;
  variant: Variant | "utxora";
  verdict: Verdict;
  expected: string;
  observed: string;
  controlTx?: string;
  setupTxs: string[];
  attackTxs: string[];
  scriptHash: string;
};

export type RawRun = RunInfo & { results: RawResult[] };

/** Resolve an anchor to the one span it names; throws when missing or ambiguous. */
export function locate(root: string, anchor: Anchor): CodeLocation {
  const lines = readFileSync(join(root, anchor.file), "utf-8").split("\n");
  const hits = lines.flatMap((line, i) => (line.includes(anchor.text) ? [i] : []));
  if (hits.length !== 1) {
    throw new Error(`anchor "${anchor.text}" found ${hits.length} times in ${anchor.file}, expected 1`);
  }
  const start = hits[0]! - (anchor.before ?? 0);
  const end = hits[0]! + anchor.after;
  if (start < 0 || end >= lines.length) throw new Error(`anchor "${anchor.text}" spans past ${anchor.file}`);
  return {
    file: anchor.file,
    startLine: start + 1,
    endLine: end + 1,
    excerpt: lines.slice(start, end + 1).join("\n"),
  };
}

const sha256 = (root: string, file: string) =>
  createHash("sha256").update(readFileSync(join(root, file))).digest("hex");

const toExecution = (r: RawResult, variant: Variant): Execution => ({
  scenarioId: r.id,
  variant,
  scriptHash: r.scriptHash,
  verdict: r.verdict,
  expected: r.expected,
  observed: r.observed,
  controlTx: r.controlTx,
  setupTxs: r.setupTxs,
  attackTxs: r.attackTxs,
});

function finding(root: string, entry: CatalogEntry, run: RawRun): ReportFinding {
  const result = (variant: Variant) =>
    run.results.find((r) => r.id === entry.id && r.variant === variant);
  const original = result("vulnerable");
  if (!original) throw new Error(`the run has no result for ${entry.id} (vulnerable)`);
  const fixed = result("fixed");

  const location = locate(root, entry.vulnerable.flaw);
  const hypothesisId = `${entry.id}/hypothesis`;
  const honestPathStillWorks = fixed?.controlTx !== undefined;
  const regressions = [
    ...(fixed === undefined ? ["The attack was not run against the fixed validator."] : []),
    ...(fixed && fixed.verdict !== "Rejected" ? [`The fix did not reject the attack: ${fixed.verdict}.`] : []),
    ...(fixed && !honestPathStillWorks ? ["The honest transaction fails on the fixed validator."] : []),
  ];

  return {
    id: entry.id,
    title: entry.title,
    category: entry.category,
    identification: {
      validator: entry.vulnerable.validator,
      scriptHash: original.scriptHash,
      sourceFile: entry.vulnerable.flaw.file,
      sourceSha256: sha256(root, entry.vulnerable.flaw.file),
    },
    hypothesis: {
      id: hypothesisId,
      category: entry.category,
      validator: entry.vulnerable.validator,
      location,
      ...entry.hypothesis,
    },
    severity: entry.severity,
    scenario: {
      id: entry.id,
      hypothesisId,
      category: entry.category,
      title: entry.title,
      ...entry.scenario,
    },
    impact: entry.impact,
    evidence: {
      original: toExecution(original, "vulnerable"),
      ...(fixed ? { fixed: toExecution(fixed, "fixed") } : {}),
    },
    remediation: {
      ...entry.remediation,
      fixedValidator: entry.fixed.validator,
      fixedLocation: locate(root, entry.fixed.fix),
    },
    regression: {
      original: original.verdict,
      fixed: fixed?.verdict ?? "Inconclusive",
      honestPathStillWorks,
      regressions,
    },
  };
}

export function buildReport(input: {
  root: string;
  run: RawRun;
  sourceCommit: string;
  generatedAt?: string;
}): SecurityReport {
  const { root, run } = input;
  // Only findings the run confirmed are reported as vulnerabilities.
  const findings = CATALOG.map((entry) => finding(root, entry, run)).filter(
    (f) => f.evidence.original.verdict === "Confirmed",
  );
  const audit = run.results
    .filter((r) => r.variant === "utxora")
    .map((r) => ({
      id: r.id,
      title: r.title,
      category: AUDIT_CATEGORIES[r.id],
      validator: "vesting.pausable_vesting",
      property: r.expected,
      execution: toExecution(r, "fixed"),
    }));

  const { results: _results, ...runInfo } = run;
  return {
    schema: SCHEMA_VERSION,
    project: "UTXORA",
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    sourceCommit: input.sourceCommit,
    run: runInfo,
    reproduce: [
      "just build",
      "just -f devnet/Justfile dev   # in another terminal; leave it running",
      "just -f off-chain/Justfile sentinel",
      "just -f off-chain/Justfile sentinel-report",
    ],
    summary: {
      confirmed: findings.length,
      fixedRejected: findings.filter((f) => f.regression.fixed === "Rejected").length,
      auditRejected: audit.filter((a) => a.execution.verdict === "Rejected").length,
      auditTotal: audit.length,
    },
    findings,
    audit,
  };
}

// ------------------------------- Markdown ------------------------------------

const code = (s: string) => `\`${s}\``;
const list = (items: string[]) => items.map((i) => `- ${i}`).join("\n");
const steps = (items: string[]) => items.map((i, n) => `${n + 1}. ${i}`).join("\n");
const txs = (hashes: string[]) => (hashes.length ? hashes.map(code).join(", ") : "none");

function executionMd(e: Execution): string {
  return [
    `- **Verdict:** ${e.verdict}`,
    `- **Script hash:** ${code(e.scriptHash)}`,
    `- **Expected:** ${e.expected}`,
    `- **Honest control tx:** ${e.controlTx ? code(e.controlTx) : "none (the control did not succeed)"}`,
    `- **Setup txs:** ${txs(e.setupTxs)}`,
    `- **Attack txs:** ${txs(e.attackTxs)}`,
    "- **Observed:**",
    "",
    "```text",
    e.observed,
    "```",
  ].join("\n");
}

function findingMd(f: ReportFinding, n: number): string {
  const loc = f.hypothesis.location;
  const fix = f.remediation.fixedLocation;
  return [
    `## ${n}. ${f.title}`,
    "",
    `**${CATEGORY_NAMES[f.category]}** · severity **${f.severity.level}** · verdict **${f.regression.original}**`,
    "",
    "### Identification",
    "",
    list([
      `Validator: ${code(f.identification.validator)}`,
      `Script hash: ${code(f.identification.scriptHash)}`,
      `Source: ${code(f.identification.sourceFile)} (sha256 ${code(f.identification.sourceSha256.slice(0, 16))}…)`,
    ]),
    "",
    "### Vulnerability",
    "",
    f.hypothesis.explanation,
    "",
    `Location: ${code(`${loc.file}:${loc.startLine}-${loc.endLine}`)}`,
    "",
    "```aiken",
    loc.excerpt,
    "```",
    "",
    "Conditions:",
    "",
    list(f.hypothesis.conditions),
    "",
    `Severity: **${f.severity.level}**. ${f.severity.justification}`,
    "",
    "### Reproducible attack",
    "",
    f.scenario.description,
    "",
    list([
      `Script UTxOs spent together: ${f.scenario.scriptInputs}`,
      `Datum: ${f.scenario.datum}`,
      `Redeemer: ${f.scenario.redeemer}`,
    ]),
    "",
    "Inputs:",
    "",
    list(f.scenario.inputs),
    "",
    "Outputs:",
    "",
    list(f.scenario.outputs),
    "",
    "Transactions:",
    "",
    steps(f.scenario.transactions),
    "",
    "### Impact",
    "",
    list([
      `Property violated: ${f.impact.property}`,
      `Assets at risk: ${f.impact.assetsAtRisk}`,
      `Consequences: ${f.impact.consequences}`,
    ]),
    "",
    "### Evidence",
    "",
    executionMd(f.evidence.original),
    "",
    "### Possible fix",
    "",
    `Cause: ${f.remediation.cause}`,
    "",
    list(f.remediation.changes),
    "",
    f.remediation.recommendation,
    "",
    `In ${code(f.remediation.fixedValidator)}, ${code(`${fix.file}:${fix.startLine}-${fix.endLine}`)}:`,
    "",
    "```aiken",
    fix.excerpt,
    "```",
    "",
    "### Regression testing",
    "",
    "| Validator | Attack | Honest transaction |",
    "|-----------|--------|--------------------|",
    `| Original | ${f.regression.original} | ${f.evidence.original.controlTx ? "succeeds" : "fails"} |`,
    `| Fixed | ${f.regression.fixed} | ${f.regression.honestPathStillWorks ? "succeeds" : "fails"} |`,
    "",
    f.regression.regressions.length
      ? `Regressions:\n\n${list(f.regression.regressions)}`
      : "No regressions: the fix rejects the attack and still accepts the honest transaction.",
    ...(f.evidence.fixed ? ["", "Evidence against the fixed validator:", "", executionMd(f.evidence.fixed)] : []),
  ].join("\n");
}

export function renderMarkdown(r: SecurityReport): string {
  const s = r.summary;
  const run = r.run;
  const section = r.auditSection ?? {
    title: "UTXORA pausable vesting",
    intro: "Attacks against the production validator, which has no vulnerable twin. Every one is expected to be Rejected.",
    summaryLabel: "UTXORA vesting",
  };
  return [
    `# ${r.project} Sentinel security report`,
    "",
    list([
      `Generated: ${r.generatedAt} from commit ${code(r.sourceCommit)}`,
      `Run: ${run.executedAt} on a ${run.environment}` +
        (run.commit ? `, commit ${code(run.commit)}${run.dirty ? " with uncommitted changes" : ""}` : ", commit not recorded"),
      `Evaluator: ${run.evaluator}`,
      `Schema: ${code(r.schema)}`,
    ]),
    "",
    "A finding is **Confirmed** only when an executed transaction broke the stated property; " +
      "**Rejected** means the validator refused the attack. These results cover these attacks " +
      "only: they are not an audit. The vulnerable validators are deliberately insecure lab " +
      "targets for test networks.",
    "",
    "## Summary",
    "",
    "| Finding | Category | Severity | Original | Fixed |",
    "|---------|----------|----------|----------|-------|",
    ...r.findings.map(
      (f, i) =>
        `| ${i + 1}. ${f.title} | ${CATEGORY_NAMES[f.category]} | ${f.severity.level} | ${f.regression.original} | ${f.regression.fixed} |`,
    ),
    "",
    `${s.confirmed} confirmed, ${s.fixedRejected} rejected by their fix. ` +
      `${section.summaryLabel}: ${s.auditRejected} of ${s.auditTotal} attacks rejected.`,
    "",
    ...(r.notes?.length ? ["Notes:", "", list(r.notes), ""] : []),
    "Reproduce:",
    "",
    "```sh",
    ...r.reproduce,
    "```",
    "",
    ...r.findings.flatMap((f, i) => [findingMd(f, i + 1), ""]),
    `## ${section.title}`,
    "",
    section.intro,
    "",
    "| Attack | Category | Property | Verdict |",
    "|--------|----------|----------|---------|",
    ...r.audit.map(
      (a) =>
        `| ${a.title} | ${a.category ? CATEGORY_NAMES[a.category] : "pause"} | ${a.property.replace(/\|/g, "/")} | ${a.execution.verdict} |`,
    ),
    "",
    ...r.audit.flatMap((a) => [`### ${a.title}`, "", executionMd(a.execution), ""]),
  ].join("\n");
}
