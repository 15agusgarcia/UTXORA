// Agent 3 for the deployed protocol: evaluates a validated AttackPlan against
// the vesting script on Preprod. Nothing is signed or submitted. Every
// transaction is built twice, with Mesh's local evaluator and with a Preprod
// node (Ogmios), and the two must agree.
//
// What exists only in the evaluation: the outputs the plan creates. They are
// hypothetical UTxOs handed to the build (`knownUtxos`), as in preprod-audit.ts.
// What is real: the script, and the protocol's Settings UTxO, which a plan
// reads as the output labelled `settings`. The payer funds fee and collateral;
// the plan's "attacker" is that payer's key, and "user" and "admin" are fixed
// keys nobody holds.
//
// The verdict is about evaluation, not about the chain: Confirmed means both
// evaluators accept an attack whose check holds, so a transaction like it
// would be valid. It is a bug in UTXORA, never a loss of funds.

import { createHash } from "node:crypto";

import {
  deserializeAddress,
  guard,
  output,
  type PartEntry,
  pubKeyAddress,
  referenceInput,
  serializeAddressObj,
  serializeData,
  spend,
  stringToHex,
  TxBuilder,
  type UTxO,
  validity,
} from "@meshsdk/core";

import { findSettingsUtxo } from "../contract.js";
import { createProvider, demeterBlockfrostUrl, loadDemeterPorts, loadDeployment } from "../node.js";
import { OgmiosEvaluator, ogmiosEndpoint, scriptRejection } from "../ogmios.js";
import { chainTime, ProtocolSettings } from "../settings.js";
import { pausableVestingScript, type VestingScript } from "../vesting.js";
import {
  type ActorName,
  type AttackMetrics,
  type AttackPlan,
  checkHolds,
  type DataContext,
  toData,
  tokenUnits,
  type TxPlan,
  validatePlan,
} from "./attack-plan.js";
import type { Verdict } from "./model.js";

export type Outcome = { result: "accepted" | "rejected" | "error"; detail: string };

/** Build `parts` with `builder`; only a failed script is a rejection. */
export async function evaluateParts(
  builder: TxBuilder,
  parts: PartEntry[],
  known: UTxO[],
  payer: string,
): Promise<Outcome> {
  try {
    await builder.build(parts, { payer, knownUtxos: known });
    return { result: "accepted", detail: "" };
  } catch (error) {
    const rejection = scriptRejection(error);
    if (rejection) return { result: "rejected", detail: rejection };
    return { result: "error", detail: error instanceof Error ? error.message : String(error) };
  }
}

export type PreprodTarget = {
  script: VestingScript;
  /** The real Settings UTxO: the plan's `settings` output. */
  settingsUtxo: UTxO;
  /** Pays fee and collateral, and stands for the plan's "attacker". */
  payer: string;
  /** The chain's current time, POSIX ms. Read afresh for every plan. */
  now: () => Promise<number>;
  local: TxBuilder;
  node: TxBuilder;
};

/**
 * Connect to the deployed protocol on Preprod: Demeter's Blockfrost for the
 * chain, and its Ogmios port for the node's evaluation (the .env seam).
 */
export async function connectPreprod(payer: string): Promise<PreprodTarget & { protocolPaused: boolean; ogmiosSource: string }> {
  const network = "preprod" as const;
  loadDemeterPorts();
  const url = demeterBlockfrostUrl(network);
  const ogmios = ogmiosEndpoint(network);
  if (!url || !ogmios) throw new Error("Needs Demeter Blockfrost and Ogmios ports for preprod in ../.env.demeter");
  const deployment = loadDeployment();
  if (!deployment) throw new Error("settings.json not found (the frontend's Deployment data)");
  const provider = createProvider({ kind: "blockfrost", url });
  const local = new TxBuilder({ network, provider });
  const node = new TxBuilder({ network, provider, evaluator: new OgmiosEvaluator(ogmios) });
  const settings = new ProtocolSettings({ provider, network, deployment, wallet: undefined as never });
  const settingsUtxo = await findSettingsUtxo(provider, settings.ref);
  if (!settingsUtxo) throw new Error("Settings UTxO not found on chain");
  return {
    script: pausableVestingScript(local, settings.ref),
    settingsUtxo,
    payer,
    now: () => chainTime(provider),
    local,
    node,
    protocolPaused: (await settings.read()).paused,
    ogmiosSource: ogmios.source,
  };
}

export const SETTINGS_LABEL = "settings";

export type PreprodPlanResult = {
  verdict: Verdict;
  expected: string;
  observed: string;
  scriptHash: string;
  /** Each evaluated transaction, by phase and label, with both evaluators' answers. */
  evaluations: { phase: "control" | "attack"; label: string; local: Outcome; node: Outcome }[];
  metrics?: AttackMetrics;
};

const FAKE_POLICY = "33".repeat(28);
const FAKE_KEYS: Partial<Record<ActorName, string>> = { user: "11".repeat(28), admin: "22".repeat(28) };
const line = (o: Outcome) => `${o.result}${o.detail ? `: ${o.detail.split("\n")[0]!.slice(0, 200)}` : ""}`;

export async function evaluatePlanOnPreprod(target: PreprodTarget, plan: AttackPlan): Promise<PreprodPlanResult> {
  const fail = (observed: string, evaluations: PreprodPlanResult["evaluations"] = []): PreprodPlanResult => ({
    verdict: "Execution Error",
    expected: plan.property,
    observed,
    scriptHash: target.script.hash,
    evaluations,
  });
  const problems = validatePlan(plan, { existing: [SETTINGS_LABEL] });
  if (problems.length) return fail(`invalid plan: ${problems.join("; ")}`);
  const minting = [...plan.control, ...plan.setup, ...plan.attack].find((t) => t.mint.length > 0);
  if (minting) return fail(`${minting.label} mints a token: minting is not evaluated on Preprod, a plan holds tokens in hypothetical outputs only`);

  const payerKeyHash = deserializeAddress(target.payer).pubKeyHash;
  const keyHash = (a: ActorName) => (a === "attacker" ? payerKeyHash : FAKE_KEYS[a]!);
  const addressOf = (to: "script" | ActorName) =>
    to === "script" ? target.script.address : to === "attacker" ? target.payer : serializeAddressObj(pubKeyAddress(keyHash(to)), 0);
  const tokenNames = new Map(plan.tokens.map((t) => [t.label, stringToHex(t.name)]));
  const now = await target.now();

  const utxos = new Map<string, UTxO>([[SETTINGS_LABEL, target.settingsUtxo]]);
  const need = (label: string) => {
    const u = utxos.get(label);
    if (!u) throw new Error(`output "${label}" does not exist`);
    return u;
  };
  const ctx: DataContext = {
    keyHash,
    txHash: (o) => need(o).input.txHash,
    outputIndex: (o) => need(o).input.outputIndex,
    policyId: () => FAKE_POLICY,
    assetName: (t) => tokenNames.get(t)!,
    time: (offset) => now + offset,
  };

  /** Make the outputs of `tx` exist, as if it were on chain. */
  const create = (tx: TxPlan) => {
    const txHash = createHash("sha256").update(`utxora-sentinel/plan/${plan.title}/${tx.label}`).digest("hex");
    for (const [i, o] of tx.outputs.entries()) {
      if (!o.label) continue;
      utxos.set(o.label, {
        input: { txHash, outputIndex: i },
        output: {
          address: addressOf(o.to),
          amount: [
            { unit: "lovelace", quantity: String(o.lovelace) },
            ...Object.entries(tokenUnits(o.tokens, (t) => FAKE_POLICY + tokenNames.get(t)!)).map(([unit, n]) => ({ unit, quantity: n.toString() })),
          ],
          ...(o.datum ? { plutusData: serializeData(toData(o.datum, ctx), "Mesh") } : {}),
        },
      });
    }
  };

  const partsOf = (tx: TxPlan): PartEntry[] => {
    const parts: PartEntry[] = [];
    for (const s of tx.spend) {
      const utxo = need(s.utxo);
      parts.push(
        utxo.output.address === target.script.address
          ? spend.plutus({
              utxo,
              script: { code: target.script.code, version: target.script.version },
              redeemer: { data: toData(s.redeemer!, ctx) },
            })
          : spend.pubKey({ utxo }),
      );
    }
    for (const r of tx.referenceInputs) parts.push(referenceInput({ utxo: need(r) }));
    for (const o of tx.outputs) {
      parts.push(
        output({
          address: addressOf(o.to),
          value: { lovelace: BigInt(o.lovelace), ...tokenUnits(o.tokens, (t) => FAKE_POLICY + tokenNames.get(t)!) },
          ...(o.datum ? { datum: { type: "inline" as const, data: toData(o.datum, ctx) } } : {}),
        }),
      );
    }
    for (const s of tx.signers) parts.push(guard.pubKey({ keyHash: keyHash(s) }));
    if (tx.validFromNow) parts.push(validity({ from: now }));
    return parts;
  };

  const evaluations: PreprodPlanResult["evaluations"] = [];
  /** Both evaluators on one transaction. */
  const judge = async (phase: "control" | "attack", tx: TxPlan) => {
    const parts = partsOf(tx);
    const known = [...utxos.values()];
    const local = await evaluateParts(target.local, parts, known, target.payer);
    const node = await evaluateParts(target.node, parts, known, target.payer);
    evaluations.push({ phase, label: tx.label, local, node });
    return { local, node };
  };

  /** Whether a transaction runs the validator: only those are worth evaluating. */
  const runsScript = (tx: TxPlan) => tx.spend.some((s) => need(s.utxo).output.address === target.script.address);
  try {
    // A lock runs no script and may hold tokens that exist only in this evaluation.
    // The control must still run the validator at least once, or it proves nothing.
    let controlRuns = false;
    for (const tx of plan.control) {
      if (!runsScript(tx)) {
        create(tx);
        continue;
      }
      controlRuns = true;
      const { local, node } = await judge("control", tx);
      if (local.result !== "accepted" || node.result !== "accepted") {
        return fail(`control ${tx.label} was not accepted by both evaluators (local ${line(local)}; node ${line(node)})`, evaluations);
      }
      create(tx);
    }
    if (!controlRuns) return fail("the control never runs the validator: it must spend a script output", evaluations);
    for (const tx of plan.setup) create(tx);

    let netOut = 0n;
    const paid = new Map<ActorName, bigint>();
    const spentLabels = new Set<string>();
    for (const tx of plan.attack) {
      const { local, node } = await judge("attack", tx);
      if (local.result === "error" || node.result === "error") {
        return fail(`attack ${tx.label} could not be evaluated (local ${line(local)}; node ${line(node)})`, evaluations);
      }
      if (local.result !== node.result) {
        return fail(`evaluators disagree on attack ${tx.label}: local ${line(local)}; node ${line(node)}`, evaluations);
      }
      if (local.result === "rejected") {
        return {
          verdict: "Rejected",
          expected: plan.property,
          observed: `attack ${tx.label} rejected by both evaluators: ${line(node)}`,
          scriptHash: target.script.hash,
          evaluations,
        };
      }
      for (const s of tx.spend) {
        spentLabels.add(s.utxo);
        const u = need(s.utxo);
        if (u.output.address === target.script.address) netOut += BigInt(u.output.amount.find((a) => a.unit === "lovelace")?.quantity ?? 0);
      }
      for (const o of tx.outputs) {
        if (o.to === "script") netOut -= BigInt(o.lovelace);
        else paid.set(o.to, (paid.get(o.to) ?? 0n) + BigInt(o.lovelace));
      }
      create(tx);
    }
    const metrics: AttackMetrics = {
      spent: Object.fromEntries(plan.check.spent.map((l) => [l, spentLabels.has(l)])),
      netOutOfScript: netOut.toString(),
      paidTo: Object.fromEntries([...paid].map(([a, v]) => [a, v.toString()])),
    };
    const { holds, facts } = checkHolds(plan.check, metrics);
    return {
      verdict: holds ? "Confirmed" : "Inconclusive",
      expected: plan.property,
      observed: `both evaluators accepted the attack; ${facts.join("; ")}.`,
      scriptHash: target.script.hash,
      evaluations,
      metrics,
    };
  } catch (error) {
    return fail(`could not build the plan: ${error instanceof Error ? error.message : String(error)}`, evaluations);
  }
}
