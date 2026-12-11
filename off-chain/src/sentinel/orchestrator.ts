// The Orchestrator: runs the five agents in order and consolidates their
// structured outputs into one run record and a Security Report. It controls
// the flow; it never judges a contract itself (spec/sentinel.md).
//
//   1. Researcher      validator -> Hypotheses
//   2. Generator       Hypothesis -> attack plans
//   3. Builder (det.)  plan -> transactions on the devnet, vulnerable and,
//                      for lab validators, the fixed twin
//   4. Verifier        executed run -> final verdict (can only be more cautious)
//   5. Remediation     Confirmed -> proposed patch, built, tested, attacked again
//   Report (det.)      Confirmed findings -> SecurityReport (sections 4.1-4.7)

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describePlan } from "./attack-plan.js";
import type { Engine } from "./engine.js";
import { executePlan, type PlanResult } from "./executor.js";
import { generate, type Generation } from "./generator.js";
import type { Lab } from "./lab.js";
import { type AuditCheck, type Execution, type ReportFinding, SCHEMA_VERSION, type SecurityReport, type Verdict } from "./model.js";
import { classifyOutcome, type Outcome, type Remediation, remediate } from "./remediation.js";
import { research, type Research } from "./researcher.js";
import { finalVerdict, review, type Review } from "./verifier.js";

export type Attempt = {
  hypothesisId: string;
  plan: number;
  title: string;
  /** Executions by variant ("vulnerable", and "fixed" for a lab twin). */
  executed: Record<string, PlanResult>;
  review?: Review;
  final: Record<string, { verdict: Verdict; reason: string }>;
};

export type PatchRun = { hypothesisId: string; plan: number; before: Verdict; patched: PlanResult[]; outcome: Outcome };

export type AgentRun = {
  schema: "sentinel-agents/1";
  startedAt: string;
  finishedAt: string;
  engine: string;
  model?: string;
  blind: boolean;
  research: Research[];
  generations: Generation[];
  attempts: Attempt[];
  remediations: (Omit<Remediation, "compiledCode"> & { attacks: PatchRun[] })[];
  /** What could not be done, and why (a stage failing never stops the run). */
  errors: string[];
};

type Log = (line: string) => void;

/** Run in parallel, a few at a time. */
async function pool<T, R>(items: T[], size: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = [];
  for (let i = 0; i < items.length; i += size) out.push(...(await Promise.all(items.slice(i, i + size).map(fn))));
  return out;
}

/** Blueprint name of a lab validator file, or undefined for other validators. */
const labName = (validator: string) => /^(vulnerable|fixed)\/(\w+)$/.exec(validator)?.[2];

export async function orchestrate(input: {
  engine: Engine;
  root: string;
  validatorFiles: string[];
  lab: Lab;
  blind: boolean;
  model?: string;
  runs?: number;
  remediation?: boolean;
  log?: Log;
}): Promise<AgentRun> {
  const { engine, root, lab, blind, model } = input;
  const log = input.log ?? (() => {});
  const runs = input.runs ?? 2;
  const errors: string[] = [];
  const startedAt = new Date().toISOString();

  // 1. Researcher
  log(`1/5 Researcher: ${input.validatorFiles.length} validators`);
  const researchResults = (
    await pool(input.validatorFiles, 3, async (validatorFile) => {
      try {
        const r = await research({ engine, root, validatorFile, blind, model });
        log(`  ${r.validator}: ${r.hypotheses.length} hypotheses${r.dropped.length ? `, ${r.dropped.length} dropped` : ""}`);
        return r;
      } catch (error) {
        errors.push(`research ${validatorFile}: ${(error as Error).message}`);
        return undefined;
      }
    })
  ).filter((r): r is Research => r !== undefined);

  // 2. Attack Generator
  const hypotheses = researchResults.flatMap((r) => r.hypotheses.map((hypothesis) => ({ r, hypothesis })));
  log(`2/5 Attack Generator: ${hypotheses.length} hypotheses`);
  const generations = (
    await pool(hypotheses, 4, async ({ r, hypothesis }) => {
      try {
        const g = await generate({ engine, root, validatorFile: r.validatorFile, hypothesis, blind: r.blind, model });
        const runnable = g.plans.filter((p) => p.problems.length === 0).length;
        log(`  ${hypothesis.id}: ${runnable}/${g.plans.length} runnable plans`);
        return g;
      } catch (error) {
        errors.push(`generate ${hypothesis.id}: ${(error as Error).message}`);
        return undefined;
      }
    })
  ).filter((g): g is Generation => g !== undefined);

  // 3. Transaction Builder (deterministic) + 4. Security Verifier
  log("3/5 Transaction Builder and 4/5 Security Verifier");
  const attempts: Attempt[] = [];
  for (const g of generations) {
    const name = labName(g.hypothesis.validator);
    if (!name) {
      errors.push(`execute ${g.hypothesis.id}: only lab validators can be executed so far`);
      continue;
    }
    const variant = g.hypothesis.validator.split("/")[0] as "vulnerable" | "fixed";
    for (const [i, { plan, problems }] of g.plans.entries()) {
      if (problems.length) continue;
      const executed: Record<string, PlanResult> = {};
      executed[variant] = await executePlan(lab, variant, name, plan);
      // A lab validator's twin is the reference: the same attack must fail there.
      if (variant === "vulnerable") executed.fixed = await executePlan(lab, "fixed", name, plan);
      const attempt: Attempt = { hypothesisId: g.hypothesis.id, plan: i + 1, title: plan.title, executed, final: {} };
      try {
        const r = await review({ engine, root, validatorFile: g.validatorFile, blind: g.blind, hypothesis: g.hypothesis, plan, results: executed, model });
        attempt.review = r.review;
        for (const [v, result] of Object.entries(executed)) {
          const f = finalVerdict(result, plan, r.review);
          attempt.final[v] = { verdict: f.final, reason: f.reason };
        }
      } catch (error) {
        // Without a review, an attack cannot be Confirmed: the Verifier has the last word.
        errors.push(`verify ${g.hypothesis.id} #${i + 1}: ${(error as Error).message}`);
        for (const [v, result] of Object.entries(executed)) {
          const verdict = result.verdict === "Confirmed" ? "Inconclusive" : result.verdict;
          attempt.final[v] = { verdict, reason: "not reviewed by the Security Verifier" };
        }
      }
      attempts.push(attempt);
      const cell = (v: string) => (executed[v] ? `${executed[v]!.verdict}${attempt.final[v]!.verdict !== executed[v]!.verdict ? `->${attempt.final[v]!.verdict}` : ""}` : "-");
      log(`  ${`${g.hypothesis.id} #${i + 1}`.padEnd(52)} ${cell(variant)} | ${cell("fixed")}`);
    }
  }

  // 5. Remediation & Regression
  const remediations: AgentRun["remediations"] = [];
  const confirmed = new Map<string, Attempt[]>();
  for (const a of attempts) {
    const g = generations.find((x) => x.hypothesis.id === a.hypothesisId)!;
    if (a.final[g.hypothesis.validator.split("/")[0]!]?.verdict !== "Confirmed") continue;
    confirmed.set(g.hypothesis.validator, [...(confirmed.get(g.hypothesis.validator) ?? []), a]);
  }
  log(`5/5 Remediation & Regression: ${confirmed.size} validators with Confirmed attacks`);
  if (input.remediation !== false) {
    for (const [validator, items] of confirmed) {
      const name = labName(validator)!;
      // One finding per hypothesis: the first confirming plan represents it.
      const byHypothesis = [...new Map(items.map((a) => [a.hypothesisId, a])).values()];
      const gens = byHypothesis.map((a) => generations.find((g) => g.hypothesis.id === a.hypothesisId)!);
      try {
        const r = await remediate({
          engine,
          root,
          validatorFile: gens[0]!.validatorFile,
          title: `${validator}.${name}.spend`,
          blind: gens[0]!.blind,
          findings: byHypothesis.map((a, i) => ({ hypothesis: gens[i]!.hypothesis, plan: gens[i]!.plans[a.plan - 1]!.plan })),
          model,
        });
        const attacks: PatchRun[] = [];
        if (r.compiledCode) {
          for (const a of attempts.filter((x) => generations.find((g) => g.hypothesis.id === x.hypothesisId)!.hypothesis.validator === validator)) {
            const plan = generations.find((g) => g.hypothesis.id === a.hypothesisId)!.plans[a.plan - 1]!.plan;
            const patched: PlanResult[] = [];
            for (let n = 0; n < runs; n++) patched.push(await executePlan(lab, "vulnerable", name, plan, r.compiledCode));
            const before = a.final.vulnerable?.verdict ?? "Inconclusive";
            attacks.push({ hypothesisId: a.hypothesisId, plan: a.plan, before, patched, outcome: classifyOutcome(before, patched) });
          }
        }
        const { compiledCode: _c, ...kept } = r;
        remediations.push({ ...kept, attacks });
        const fixed = attacks.filter((x) => x.outcome === "fixed").length;
        log(`  ${validator}: built ${r.built}, ${fixed}/${items.length} confirmed attacks fixed, ${r.tests?.regressions.length ?? "?"} test regressions`);
      } catch (error) {
        errors.push(`remediate ${validator}: ${(error as Error).message}`);
      }
    }
  }

  return {
    schema: "sentinel-agents/1",
    startedAt,
    finishedAt: new Date().toISOString(),
    engine: engine.name,
    model,
    blind,
    research: researchResults,
    generations,
    attempts,
    remediations,
    errors,
  };
}

// ------------------------------- Report --------------------------------------

const toExecution = (id: string, variant: "vulnerable" | "fixed", r: PlanResult, verifier?: { verdict: Verdict; reason: string }): Execution => ({
  scenarioId: id,
  variant,
  scriptHash: r.scriptHash,
  verdict: verifier?.verdict ?? r.verdict,
  expected: r.expected,
  observed: verifier && verifier.verdict !== r.verdict ? `${r.observed}\n\nSecurity Verifier: executed as ${r.verdict}; ${verifier.reason}` : r.observed,
  controlTx: r.controlTx,
  setupTxs: r.setupTxs,
  attackTxs: r.attackTxs,
});

/** The Security Report of an agent run: Confirmed findings, then every other attempt. */
export function agentReport(run: AgentRun, root: string, sourceCommit: string): SecurityReport {
  const findings: ReportFinding[] = [];
  const audit: AuditCheck[] = [];
  const seen = new Set<string>();
  for (const a of run.attempts) {
    const g = run.generations.find((x) => x.hypothesis.id === a.hypothesisId)!;
    const h = g.hypothesis;
    const variant = h.validator.split("/")[0] as "vulnerable" | "fixed";
    const plan = g.plans[a.plan - 1]!.plan;
    const final = a.final[variant]!;
    const id = `${h.id}#${a.plan}`;
    if (final.verdict !== "Confirmed" || seen.has(h.id)) {
      audit.push({ id, title: `${plan.title} (${h.validator})`, category: h.category, validator: h.validator, property: plan.property, execution: toExecution(id, variant, a.executed[variant]!, final) });
      continue;
    }
    seen.add(h.id);
    const rem = run.remediations.find((r) => r.findings.includes(h.id));
    const assessment = rem?.proposal.assessments.find((x) => x.id === h.id);
    const patchRuns = rem?.attacks.find((x) => x.hypothesisId === h.id && x.plan === a.plan);
    const firstEdit = rem?.proposal.edits[0];
    const d = describePlan(plan);
    const regressions = [
      ...(rem ? [] : ["No fix was proposed (remediation was skipped or failed)."]),
      ...(rem && !rem.built ? ["The proposed fix does not compile."] : []),
      ...(rem?.tests?.regressions ?? []).map((t) => `Aiken test ${t} no longer passes.`),
      ...(patchRuns && patchRuns.outcome !== "fixed" ? [`Against the patch: ${patchRuns.outcome}.`] : []),
      ...(rem?.attacks ?? []).filter((x) => x.outcome === "honest use broken" || x.outcome === "now vulnerable").map((x) => `${x.hypothesisId} #${x.plan} against the patch: ${x.outcome}.`),
    ];
    findings.push({
      id,
      title: plan.title,
      category: h.category,
      identification: {
        validator: h.validator,
        scriptHash: a.executed[variant]!.scriptHash,
        sourceFile: h.location.file,
        sourceSha256: createHash("sha256").update(readFileSync(join(root, h.location.file))).digest("hex"),
      },
      hypothesis: h,
      severity: assessment?.severity ?? { level: "high", justification: "Not assessed (no remediation); confirmed by execution." },
      scenario: {
        id,
        hypothesisId: h.id,
        category: h.category,
        title: plan.title,
        description: plan.description,
        property: plan.property,
        ...d,
        transactions: [...plan.control.map((t) => `control ${t.label} (${t.payer})`), ...plan.setup.map((t) => `setup ${t.label} (${t.payer})`), ...plan.attack.map((t) => `attack ${t.label} (${t.payer})`)],
      },
      impact: assessment?.impact ?? { property: plan.property, assetsAtRisk: "Not assessed.", consequences: "Not assessed." },
      evidence: {
        original: toExecution(id, variant, a.executed[variant]!, final),
        ...(patchRuns?.patched[0] ? { fixed: toExecution(id, "fixed", patchRuns.patched[0]) } : {}),
      },
      remediation: {
        cause: rem?.proposal.cause ?? "No fix was proposed.",
        changes: rem?.proposal.recommendations ?? [],
        recommendation: rem ? "A proposed patch, built and tested in isolation; review it before applying. It was not applied to the repository." : "",
        fixedValidator: rem ? `proposed patch to ${rem.validatorFile}` : "none",
        fixedLocation: {
          file: rem?.validatorFile ?? h.location.file,
          startLine: firstEdit?.startLine ?? h.location.startLine,
          endLine: firstEdit?.endLine ?? h.location.endLine,
          excerpt: rem?.diff ?? "",
        },
      },
      regression: {
        original: final.verdict,
        fixed: patchRuns ? (patchRuns.outcome === "fixed" ? "Rejected" : patchRuns.patched[0]!.verdict) : "Inconclusive",
        honestPathStillWorks: patchRuns ? patchRuns.outcome !== "honest use broken" : false,
        regressions,
      },
    });
  }
  const runInfo = {
    executedAt: run.startedAt,
    environment: "local Yaci devnet",
    evaluator: `MeshJS local script evaluation; agents on ${run.engine}${run.model ? `, ${run.model}` : ""}${run.blind ? ", blind" : ""}`,
  };
  return {
    schema: SCHEMA_VERSION,
    project: "UTXORA",
    generatedAt: new Date().toISOString(),
    sourceCommit,
    run: runInfo,
    reproduce: [
      "just build",
      "just -f devnet/Justfile dev   # in another terminal; leave it running",
      `just -f off-chain/Justfile sentinel-agents${run.model ? ` --model ${run.model}` : ""}`,
    ],
    summary: {
      confirmed: findings.length,
      fixedRejected: findings.filter((f) => f.regression.fixed === "Rejected").length,
      auditRejected: audit.filter((a) => a.execution.verdict === "Rejected").length,
      auditTotal: audit.length,
    },
    findings,
    audit,
    auditSection: {
      title: "Other attacks",
      intro: "Every other executed attack plan, with its final verdict after the Security Verifier. A Rejected generated plan is evidence for this plan only; an Inconclusive one leaves its hypothesis open.",
      summaryLabel: "Other attacks",
    },
    notes: [
      "Every finding was produced by the agents: hypotheses by the Researcher, attacks by the Attack Generator, verdicts by execution and the Security Verifier, fixes by Remediation. The hand-written catalog was not used.",
      "\"Fixed\" is the proposed patch, not the repository's fixed validator; it is a suggestion to review.",
      ...run.errors.map((e) => `Not completed: ${e}`),
    ],
  };
}
