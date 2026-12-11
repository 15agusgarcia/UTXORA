// Agent 4, the Security Verifier: the final word on each executed attack.
//
// Execution gives a verdict (lab.ts `verify`). The Verifier then asks a model
// two questions about the run, and applies the answers by fixed rules:
//
//   - Did the attack exercise the hypothesis? A Rejected plan that did not
//     (wrong redeemer, missing step) is Inconclusive, not a defense.
//   - Can an honest use reach the check? If so, the model proposes stricter
//     thresholds; `tighten` only ever makes the check harder, and the
//     executed metrics are judged again against it, deterministically.
//
// The model can only lower a verdict, never raise one: Confirmed always needs
// an executed attack whose measured effect meets a check the model could not
// loosen (spec/sentinel.md).

import { z } from "zod";

import { ACTORS, type AttackMetrics, type AttackPlan, checkHolds, type Check, tighten } from "./attack-plan.js";
import { DEFAULT_MODEL, type Engine } from "./engine.js";
import type { PlanResult } from "./executor.js";
import type { Hypothesis, Verdict } from "./model.js";
import { collectSources, render } from "./researcher.js";

export const ReviewOutput = z.object({
  faithful: z.boolean().describe("The attack transactions exercise the weakness the hypothesis describes."),
  faithfulReason: z.string(),
  honestReach: z.string().describe(
    "The most an honest use of the protocol could achieve on the check's measures, for the same UTxOs, and why.",
  ),
  checkSound: z.boolean().describe("No honest use can meet every part of the check."),
  stricterCheck: z
    .object({
      netOutOfScript: z.number().int().nullable(),
      paidTo: z.array(z.object({ actor: z.enum(ACTORS), lessThan: z.number().int() })),
    })
    .describe("When the check is not sound: thresholds that only a real violation meets. Otherwise null and []."),
});
export type Review = z.infer<typeof ReviewOutput>;

export const SYSTEM_PROMPT = `You are the Security Verifier of Sentinel, a security tool that tests Cardano smart contracts written in Aiken. An attack plan was executed on a local devnet against a spending validator. You review whether the run is a fair test. You do not decide the verdict: fixed rules apply your answers, and they can only make a verdict more cautious.

You receive the hypothesis, the validator's source, the plan (its transactions and its check) and the result of the execution, including what the attack measurably did.

Answer two questions.

1. faithful: do the attack transactions exercise the weakness the hypothesis describes? Check the redeemers (an enum variant is con<i>() by its position in the type, counting from 0), the datums, which UTxOs are spent together and who signs. If the plan uses the wrong redeemer, skips a step, or would be rejected for a reason unrelated to the hypothesis (a missing signature the hypothesis does not involve, for example), it is not faithful. Say exactly what is wrong.

2. checkSound: the check says what the attack achieved (spent outputs; netOutOfScript, the minimum lovelace the attack took out of the script; paidTo, an actor paid less than an amount). Work out what an honest use of the same UTxOs could legitimately achieve under the protocol's intended rules (honestReach), and say whether an honest use could meet every part of the check. If it could, the check is not sound: give stricterCheck thresholds that only a real violation meets (for example netOutOfScript just above the honest maximum). If the check is sound, stricterCheck has null and [].

Reason from the code and the protocol's evident intent, not from the execution result: a check is not sound just because the attack met it.`;

export type Verified = {
  hypothesisId: string;
  plan: number;
  title: string;
  review: Review;
  /** The check the final verdicts are judged against (the plan's, or tightened). */
  check: Check;
  variants: Record<string, { executed: Verdict; final: Verdict; reason: string }>;
};

/** The final verdict for one executed variant, from the review, by fixed rules. */
export function finalVerdict(result: PlanResult, plan: AttackPlan, review: Review): { final: Verdict; reason: string; check: Check } {
  const check = review.checkSound ? plan.check : tighten(plan.check, review.stricterCheck);
  switch (result.verdict) {
    case "Rejected":
      return review.faithful
        ? { final: "Rejected", reason: "the validator rejected a faithful attack", check }
        : { final: "Inconclusive", reason: `rejected, but the plan did not test the hypothesis: ${review.faithfulReason}`, check };
    case "Confirmed": {
      if (!review.faithful) {
        return { final: "Inconclusive", reason: `the check held, but the plan did not test the hypothesis: ${review.faithfulReason}`, check };
      }
      if (review.checkSound) return { final: "Confirmed", reason: "a faithful attack met a sound check", check };
      if (!result.metrics) return { final: "Inconclusive", reason: "the check is not sound and no metrics were recorded", check };
      const { holds, facts } = checkHolds(check, result.metrics as AttackMetrics);
      return holds
        ? { final: "Confirmed", reason: `the check was not sound; the attack still meets the stricter one: ${facts.join("; ")}`, check }
        : { final: "Inconclusive", reason: `the check was not sound; under the stricter one: ${facts.join("; ")}`, check };
    }
    default:
      return { final: result.verdict, reason: result.observed.split("\n")[0]!, check };
  }
}

export async function review(input: {
  engine: Engine;
  root: string;
  validatorFile: string;
  blind: boolean;
  hypothesis: Hypothesis;
  plan: AttackPlan;
  results: Record<string, PlanResult>;
  model?: string;
}): Promise<{ review: Review; model: string; usage: unknown }> {
  const files = collectSources(input.root, input.validatorFile, input.blind);
  const shown = (path: string) => files.find((f) => f.path === path)?.shownPath ?? path;
  const h = input.hypothesis;
  const execution = Object.fromEntries(
    Object.entries(input.results).map(([variant, r]) => [
      variant === "vulnerable" ? "this validator" : `a revised version (${variant})`,
      { verdict: r.verdict, observed: r.observed.split("\n").slice(0, 3).join(" "), metrics: r.metrics },
    ]),
  );
  const user =
    `Hypothesis:\n${JSON.stringify({ category: h.category, location: { ...h.location, file: shown(h.location.file) }, explanation: h.explanation }, null, 2)}\n\n` +
    `Plan:\n${JSON.stringify(input.plan, null, 2)}\n\n` +
    `Execution:\n${JSON.stringify(execution, null, 2)}\n\n` +
    `The validator is ${files[0]!.shownPath}; the other files are modules it imports.\n\n${files.map(render).join("\n\n")}`;
  const answer = await input.engine.ask({ schema: ReviewOutput, system: SYSTEM_PROMPT, user, model: input.model ?? DEFAULT_MODEL });
  if (answer.refusal !== undefined || !answer.output) {
    const why = answer.refusal !== undefined ? `declined: ${answer.refusal}` : `no structured output (stop reason ${answer.stopReason})`;
    throw new Error(`The Security Verifier returned no review for ${h.id}: ${why}`);
  }
  return { review: answer.output, model: answer.model, usage: answer.usage };
}
