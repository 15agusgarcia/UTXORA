// The agent report from a synthetic run: only a finally-Confirmed attack is a
// finding; everything else, including what the Verifier lowered, is listed
// with its final verdict.

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import type { PlanResult } from "./executor.js";
import type { Generation } from "./generator.js";
import { type AgentRun, agentReport } from "./orchestrator.js";
import { DATUM_HIJACKING_PLAN as plan } from "./reference-plans.js";
import { renderMarkdown } from "./report.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const file = "on-chain/validators/vulnerable/datum_hijacking.ak";

const hypothesis = (n: number) => ({
  id: `vulnerable/datum_hijacking/datum-hijacking/${n}`,
  category: "datum-hijacking" as const,
  validator: "vulnerable/datum_hijacking",
  location: { file, startLine: 20, endLine: 30, excerpt: "..." },
  explanation: "The continuing datum is not compared.",
  conditions: ["a vault"],
  origin: "researcher" as const,
});
const executed = (verdict: PlanResult["verdict"]): PlanResult => ({
  verdict,
  setupTxs: ["s"],
  attackTxs: ["a"],
  controlTx: "c",
  expected: plan.property,
  observed: "observed",
  scriptHash: "ab",
});
const generation = (n: number): Generation => ({
  schema: "sentinel-attacks/1",
  hypothesis: hypothesis(n),
  validatorFile: file,
  blind: true,
  engine: "fake",
  model: "fake",
  generatedAt: "",
  plans: [{ plan, problems: [] }],
  retried: false,
  notes: "",
  usage: [],
});

const run: AgentRun = {
  schema: "sentinel-agents/1",
  startedAt: "2026-12-11T00:00:00Z",
  finishedAt: "2026-12-11T01:00:00Z",
  engine: "fake",
  blind: true,
  research: [],
  generations: [generation(1), generation(2)],
  attempts: [
    {
      hypothesisId: hypothesis(1).id,
      plan: 1,
      title: plan.title,
      executed: { vulnerable: executed("Confirmed"), fixed: executed("Rejected") },
      final: { vulnerable: { verdict: "Confirmed", reason: "sound" }, fixed: { verdict: "Rejected", reason: "" } },
    },
    {
      hypothesisId: hypothesis(2).id,
      plan: 1,
      title: plan.title,
      executed: { vulnerable: executed("Rejected"), fixed: executed("Rejected") },
      final: { vulnerable: { verdict: "Inconclusive", reason: "wrong redeemer" }, fixed: { verdict: "Inconclusive", reason: "" } },
    },
  ],
  remediations: [
    {
      schema: "sentinel-remediation/1",
      validator: "vulnerable/datum_hijacking",
      validatorFile: file,
      engine: "fake",
      model: "fake",
      generatedAt: "",
      findings: [hypothesis(1).id],
      proposal: {
        cause: "No datum comparison.",
        edits: [{ file: "validators/target.ak", startLine: 24, endLine: 31, quote: "x", replacement: "y" }],
        recommendations: ["Compare the continuing datum."],
        expectedTestChanges: [],
        assessments: [
          {
            id: hypothesis(1).id,
            severity: { level: "critical", justification: "Anyone can take the vault." },
            impact: { property: "owner fixed", assetsAtRisk: "the vault's ADA", consequences: "theft" },
          },
        ],
      },
      attempts: [{ problems: [] }],
      diff: "--- a\n+++ b\n",
      built: true,
      tests: { regressions: [], expectedChanges: [], unexpectedlyStillPassing: [], before: 1, after: 1 },
      usage: [],
      attacks: [
        { hypothesisId: hypothesis(1).id, plan: 1, before: "Confirmed", patched: [executed("Rejected"), executed("Rejected")], outcome: "fixed" },
      ],
    },
  ],
  errors: ["generate x: declined"],
};

describe("agentReport", () => {
  const report = agentReport(run, ROOT, "abc");

  it("reports only the finally Confirmed attack as a finding, with the agents' assessment", () => {
    expect(report.findings).toHaveLength(1);
    const f = report.findings[0]!;
    expect(f.severity.level).toBe("critical");
    expect(f.impact.assetsAtRisk).toBe("the vault's ADA");
    expect(f.regression).toMatchObject({ original: "Confirmed", fixed: "Rejected", honestPathStillWorks: true, regressions: [] });
    expect(f.identification.sourceSha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("lists the rest with the Verifier's final verdict and its reason", () => {
    expect(report.audit).toHaveLength(1);
    expect(report.audit[0]!.execution.verdict).toBe("Inconclusive");
    expect(report.audit[0]!.execution.observed).toContain("wrong redeemer");
    expect(report.summary).toMatchObject({ confirmed: 1, fixedRejected: 1, auditTotal: 1 });
  });

  it("renders sections 4.1-4.7, the other attacks and what did not complete", () => {
    const md = renderMarkdown(report);
    for (const s of ["### Identification", "### Vulnerability", "### Reproducible attack", "### Impact", "### Evidence", "### Possible fix", "### Regression testing", "## Other attacks"]) {
      expect(md).toContain(s);
    }
    expect(md).toContain("Not completed: generate x: declined");
    expect(md).not.toContain("UTXORA vesting:");
  });
});
