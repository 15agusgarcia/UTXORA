// Agent 3, the Transaction Builder, for generated attacks: turns a validated
// AttackPlan into transactions on the lab devnet, and lets the lab's verifier
// (lab.ts `verify`) judge them. Deterministic: no model runs here.
//
// The verdict rules are the lab's: the control must be accepted, a failed
// script makes the attack Rejected, any other failure is an Execution Error,
// and Confirmed needs the plan's check to hold after the attack is on chain.

import {
  ForgeScript,
  guard,
  mint,
  output,
  referenceInput,
  resolveScriptHash,
  spend,
  stringToHex,
  type UTxO,
  validity,
} from "@meshsdk/core";

import {
  type ActorName,
  type AttackMetrics,
  type AttackPlan,
  checkHolds,
  type DataContext,
  toData,
  type TxPlan,
  validatePlan,
} from "./attack-plan.js";
import { chainTime } from "../settings.js";
import { type Actor, type Finding, type Lab, labScript, outputAt, send, totalLovelace, type Variant, verify } from "./lab.js";

export type PlanResult = Finding & { scriptHash: string; metrics?: AttackMetrics };

const lovelaceOf = (utxo: UTxO) => totalLovelace([utxo]);

/**
 * Run one plan against one variant of a lab validator (`name` as in the
 * blueprint: on-chain/validators/<variant>/<name>.ak).
 */
export async function executePlan(
  lab: Lab,
  variant: Variant,
  name: string,
  plan: AttackPlan,
  /** Compiled code to attack instead of the blueprint's (a proposed patch). */
  compiledCode?: string,
): Promise<PlanResult> {
  const problems = validatePlan(plan);
  if (problems.length) {
    return {
      verdict: "Execution Error",
      setupTxs: [],
      attackTxs: [],
      expected: plan.property,
      observed: `invalid plan: ${problems.join("; ")}`,
      scriptHash: "",
    };
  }

  const actors: Record<ActorName, Actor> = { user: lab.user, attacker: lab.attacker, admin: lab.admin };
  // The admin's one-signature policy; a fresh name per run, so tokens of
  // earlier runs never count.
  const policy = ForgeScript.withOneSignature(lab.admin.address);
  const policyId = resolveScriptHash(policy);
  const suffix = `-${variant.slice(0, 3)}-${Date.now().toString(36)}`;
  const tokenNames = new Map(plan.tokens.map((t) => [t.label, stringToHex(`${t.name}${suffix}`.slice(0, 32))]));

  const utxos = new Map<string, UTxO>();
  const now = await chainTime(lab.provider);
  const ctx: DataContext = {
    time: (offset) => now + offset,
    keyHash: (a) => actors[a].keyHash,
    txHash: (o) => need(o).input.txHash,
    outputIndex: (o) => need(o).input.outputIndex,
    policyId: () => policyId,
    assetName: (t) => tokenNames.get(t)!,
  };
  function need(label: string): UTxO {
    const u = utxos.get(label);
    if (!u) throw new Error(`output "${label}" is not on chain`);
    return u;
  }

  let script: ReturnType<typeof labScript>;
  try {
    script = labScript(lab, variant, name, plan.params.map((p) => toData(p, ctx)) as string[], compiledCode);
  } catch (error) {
    return {
      verdict: "Execution Error",
      setupTxs: [],
      attackTxs: [],
      expected: plan.property,
      observed: `could not apply the parameters: ${(error as Error).message}`,
      scriptHash: "",
    };
  }
  const addressOf = (to: "script" | ActorName) => (to === "script" ? script.address : actors[to].address);

  let netOut = 0n;
  let metrics: AttackMetrics | undefined;
  const paid = new Map<ActorName, bigint>();

  async function run(tx: TxPlan, phase: "control" | "setup" | "attack"): Promise<string> {
    const parts = [];
    for (const s of tx.spend) {
      const utxo = need(s.utxo);
      if (utxo.output.address === script.address) {
        parts.push(
          spend.plutus({
            utxo,
            script: { code: script.code, version: script.version },
            redeemer: { data: toData(s.redeemer!, ctx) },
          }),
        );
        if (phase === "attack") netOut += lovelaceOf(utxo);
      } else {
        parts.push(spend.pubKey({ utxo }));
      }
    }
    for (const r of tx.referenceInputs) parts.push(referenceInput({ utxo: need(r) }));
    if (tx.mint.length) {
      parts.push(mint.native({ script: policy, assets: Object.fromEntries(tx.mint.map((t) => [tokenNames.get(t)!, 1n])) }));
    }
    for (const o of tx.outputs) {
      parts.push(
        output({
          address: addressOf(o.to),
          value: { lovelace: BigInt(o.lovelace), ...Object.fromEntries(o.tokens.map((t) => [policyId + tokenNames.get(t)!, 1n])) },
          ...(o.datum ? { datum: { type: "inline" as const, data: toData(o.datum, ctx) } } : {}),
        }),
      );
      if (phase === "attack") {
        if (o.to === "script") netOut -= BigInt(o.lovelace);
        else paid.set(o.to, (paid.get(o.to) ?? 0n) + BigInt(o.lovelace));
      }
    }
    for (const s of tx.signers) parts.push(guard.pubKey({ keyHash: actors[s].keyHash }));
    if (tx.validFromNow) parts.push(validity({ from: await chainTime(lab.provider) }));

    const hash = await send(lab, actors[tx.payer], parts);
    // Explicit outputs keep their order, so output i is the i-th listed.
    for (const [i, o] of tx.outputs.entries()) if (o.label) utxos.set(o.label, await outputAt(lab, hash, i));
    return hash;
  }

  const finding = await verify({
    expected: plan.property,
    control: async (txs) => {
      let last = "";
      for (const tx of plan.control) {
        last = await run(tx, "control");
        txs.push(last);
      }
      return last;
    },
    setup: async (txs) => {
      for (const tx of plan.setup) txs.push(await run(tx, "setup"));
    },
    attack: async (txs) => {
      for (const tx of plan.attack) txs.push(await run(tx, "attack"));
    },
    check: async () => {
      const spent: Record<string, boolean> = {};
      for (const label of plan.check.spent) {
        const u = need(label);
        spent[label] = !(await lab.provider.fetchAddressUTxOs(u.output.address)).some(
          (x) => x.input.txHash === u.input.txHash && x.input.outputIndex === u.input.outputIndex,
        );
      }
      metrics = {
        spent,
        netOutOfScript: netOut.toString(),
        paidTo: Object.fromEntries([...paid].map(([a, v]) => [a, v.toString()])),
      };
      const { holds, facts } = checkHolds(plan.check, metrics);
      return { violated: holds, observed: `${facts.join("; ")}.` };
    },
  });
  return { ...finding, scriptHash: script.hash, ...(metrics ? { metrics } : {}) };
}
