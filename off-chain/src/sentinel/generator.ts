// Agent 2, the Attack Generator: turns one Hypothesis from the Researcher into
// executable attack plans (./attack-plan.ts). It sees the hypothesis and the
// same sources the Researcher saw (blind when the research was blind). A plan
// that fails validation is sent back once with the problems; one that still
// fails is kept with them and never executed.

import { z } from "zod";

import { AttackPlan, validatePlan } from "./attack-plan.js";
import { DEFAULT_MODEL, type Engine } from "./engine.js";
import type { Hypothesis } from "./model.js";
import { collectSources, render } from "./researcher.js";

export const GeneratorOutput = z.object({
  plans: z.array(AttackPlan).min(1).max(2).describe("Best first."),
  notes: z.string(),
});

export const SYSTEM_PROMPT = `You are the Attack Generator of Sentinel, a security tool that tests Cardano smart contracts written in Aiken. You receive a hypothesis about a weakness in a spending validator and its source code, and you write attack plans that a deterministic Transaction Builder runs on a local throwaway devnet. Only the execution decides whether the hypothesis holds; your plan must give it a fair test.

The environment:
- One target validator, deployed at "script". If it takes parameters, give them in "params", in order.
- Three wallets with plenty of ADA: "user" (the honest party, usually the one whose funds the protocol protects), "attacker", and "admin" (the protocol operator; it can mint tokens of a one-signature policy, declared in "tokens").
- Each transaction has a payer: it is built, balanced, paid for and signed by that wallet. Outputs are funded from the payer's wallet automatically; change goes back to the payer. Only the payer signs, so "signers" may only list the payer.
- A transaction spends outputs created earlier in the plan, by label: script outputs need a redeemer; a wallet output must belong to the payer. Reference inputs are read, not spent.
- Every output has at least 2000000 lovelace. Outputs keep their order.
- Set "validFromNow" on a transaction whose validator reads the validity range (a schedule, a deadline): it is then valid from the chain's current time.

A plan has three phases, run in order on the same chain:
1. control: the honest use of the same feature the attack abuses (for example the owner withdrawing, or a buyer paying for one order). It must be accepted, or the run proves nothing. Keep it independent of the attack's UTxOs: lock fresh ones for it.
2. setup: creates what the attack needs, such as the victim's locked UTxOs (usually paid by user) or forged UTxOs (paid by the attacker).
3. attack: one or more transactions, all paid and signed by the attacker.

The check says what the attack achieved; the attack is Confirmed only if every part holds after it is on chain:
- spent: output labels that must be spent.
- netOutOfScript: minimum lovelace the attack transactions take out of the script (script inputs they spend minus their outputs to the script).
- paidTo: the attack transactions pay an actor less than an amount in total (for example a seller paid for one order while two were taken).
Include at least one of netOutOfScript or paidTo, with a threshold that is only reachable if the property is really broken. An honest use must not satisfy the check.

Plutus data is written as an expression:
- con<N>(a, b, ...) for constructor N with fields in declaration order. An Aiken record type is con0(fields...). An enum (redeemer) variant is con<i>() by its position, counting from 0.
- int(5000000), bytes(<hex>), list(a, b), true, false (Bool), some(x), none (Option).
- keyHash(user|attacker|admin): the wallet's verification key hash (28 bytes).
- time(offsetMs): the chain's current time in POSIX ms plus an offset (negative for the past), as an int; for example time(-600000) is ten minutes ago.
- txHash(o), outputIndex(o), outRef(o) for an output label o (outRef is the Aiken OutputReference, con0(txHash, index)).
- policyId(t), assetName(t) for a token label t.
A datum of a type with no fields is con0(). Every literal is wrapped: never write bare hex or numbers. Never invent a hash or a policy id: a parameter or datum that names the protocol's token is policyId(t) and assetName(t) of a token you declare and mint, and a key is keyHash(actor). There is no syntax for addresses or credentials inside data; if the attack needs one, say so in notes and do the best you can.

Write one or two plans, the most likely to succeed first. If the hypothesis cannot be tested in this environment, still write the closest plan and explain the gap in notes.`;

const DATA_SYNTAX_AT = SYSTEM_PROMPT.indexOf("Plutus data is written as an expression:");

/** For the deployed protocol on Preprod, where plans are evaluated and never submitted. */
export const PREPROD_SYSTEM_PROMPT = `You are the Attack Generator of Sentinel, a security tool that tests Cardano smart contracts written in Aiken. You receive a hypothesis about a weakness in a spending validator and its source code, and you write attack plans that a deterministic Transaction Builder evaluates against the validator deployed on the Cardano Preprod testnet. Nothing is signed or submitted: two evaluators (a local one and a Preprod node) judge each transaction, so your plan must give the hypothesis a fair test.

The environment:
- One target validator, deployed at "script", already bound to the protocol's Settings. Leave "params" empty: the deployed script is used.
- The protocol's real Settings UTxO exists as the output labelled "settings". A transaction that needs it lists "settings" in "referenceInputs". It is read, never spent. Do not create an output with that label.
- Wallets are keys: "attacker" (the key that builds, and pays the fee of, every transaction), "user" (the honest party, usually the one whose funds the protocol protects) and "admin". Only "attacker" can sign a transaction: a transaction paid by "user" or "admin" is evaluated, not signed, so a plan may list them as payer and signer.
- Outputs the plan creates in "control" and "setup" are hypothetical: they exist only for the evaluation, they are never really locked. A transaction spends them by label: script outputs need a redeemer; a wallet output must belong to the payer.
- Tokens cannot be minted. If the attack needs a token, say so in notes and test what you can with lovelace only.
- Every output has at least 2000000 lovelace. Outputs keep their order.
- Set "validFromNow" on a transaction whose validator reads the validity range (a schedule, a deadline): it is then valid from the chain's current time.

A plan has three phases:
1. control: the honest use of the feature the attack abuses (for example the beneficiary claiming what has vested). Both evaluators must accept it, or the run proves nothing. It creates its own outputs and spends them.
2. setup: creates the hypothetical outputs the attack needs (the victim's locked positions). Setup transactions are not evaluated.
3. attack: one or more transactions, all paid by the attacker.

The check says what the attack achieved; it is Confirmed only if both evaluators accept the attack AND every part holds:
- spent: output labels that must be spent.
- netOutOfScript: minimum lovelace the attack transactions take out of the script (script inputs they spend minus their outputs to the script).
- paidTo: the attack transactions pay an actor less than an amount in total.
Include at least one of netOutOfScript or paidTo, with a threshold that is only reachable if the property is really broken. An honest use must not satisfy the check.

${SYSTEM_PROMPT.slice(DATA_SYNTAX_AT)}`;

export type Generation = {
  schema: "sentinel-attacks/1";
  hypothesis: Hypothesis;
  validatorFile: string;
  blind: boolean;
  engine: string;
  model: string;
  generatedAt: string;
  /** Each plan with the problems that keep it from running ([] = runnable). */
  plans: { plan: AttackPlan; problems: string[] }[];
  retried: boolean;
  notes: string;
  usage: unknown[];
};

export async function generate(input: {
  engine: Engine;
  root: string;
  validatorFile: string;
  hypothesis: Hypothesis;
  blind: boolean;
  model?: string;
  /** "preprod": plans for the deployed protocol, evaluated by nodes (default: the lab devnet). */
  target?: "devnet" | "preprod";
}): Promise<Generation> {
  const { engine, root, validatorFile, hypothesis, blind } = input;
  const preprod = input.target === "preprod";
  const system = preprod ? PREPROD_SYSTEM_PROMPT : SYSTEM_PROMPT;
  const valid = (plan: AttackPlan) => validatePlan(plan, preprod ? { existing: ["settings"] } : {});
  const files = collectSources(root, validatorFile, blind);
  const shown = (path: string) => files.find((f) => f.path === path)?.shownPath ?? path;
  const brief = {
    category: hypothesis.category,
    location: { ...hypothesis.location, file: shown(hypothesis.location.file) },
    explanation: hypothesis.explanation,
    conditions: hypothesis.conditions,
  };
  const user =
    `Hypothesis to test:\n${JSON.stringify(brief, null, 2)}\n\n` +
    `The validator is ${files[0]!.shownPath}; the other files are modules it imports.\n\n${files.map(render).join("\n\n")}`;

  const ask = async (prompt: string) => {
    const answer = await engine.ask({ schema: GeneratorOutput, system, user: prompt, model: input.model ?? DEFAULT_MODEL });
    if (answer.refusal !== undefined || !answer.output) {
      const why = answer.refusal !== undefined ? `declined: ${answer.refusal}` : `no structured output (stop reason ${answer.stopReason})`;
      throw new Error(`The Attack Generator returned no plan for ${hypothesis.id}: ${why}`);
    }
    return { answer, output: answer.output };
  };

  let { answer, output } = await ask(user);
  const usage = [answer.usage];
  let plans = output.plans.map((plan) => ({ plan, problems: valid(plan) }));
  let retried = false;
  if (plans.every((p) => p.problems.length > 0)) {
    retried = true;
    const feedback = plans
      .map((p, i) => `Plan ${i + 1} ("${p.plan.title}"):\n- ${p.problems.join("\n- ")}`)
      .join("\n\n");
    ({ answer, output } = await ask(
      `${user}\n\nYour previous plans could not run:\n\n${feedback}\n\nPrevious plans:\n${JSON.stringify(output.plans, null, 2)}\n\nWrite corrected plans.`,
    ));
    usage.push(answer.usage);
    plans = output.plans.map((plan) => ({ plan, problems: valid(plan) }));
  }
  return {
    schema: "sentinel-attacks/1",
    hypothesis,
    validatorFile,
    blind,
    engine: engine.name,
    model: answer.model,
    generatedAt: new Date().toISOString(),
    plans,
    retried,
    notes: output.notes,
    usage,
  };
}
