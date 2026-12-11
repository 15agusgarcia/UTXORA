// `just sentinel-preprod <payerAddress>`: attack the deployed vesting validator
// on Preprod and let two evaluators judge each transaction: Mesh's local one
// and the Preprod node itself, through Ogmios (Demeter). Nothing is signed or
// submitted and no funds are locked: the attacked positions are hypothetical
// UTxOs handed to the build (`knownUtxos`), while the Settings UTxO is the real
// one on chain. The payer only funds the fee and collateral of each draft.
//
// Writes ../reports/sentinel/preprod-results.json.

import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";

import { requiredRemainder, vestingDatumToData } from "@contracts-library/meshjs";
import {
  deserializeAddress,
  guard,
  mConStr0,
  mConStr1,
  type PartEntry,
  referenceInput,
  serializeData,
  TxBuilder,
  type UTxO,
  validity,
} from "@meshsdk/core";

import { findSettingsUtxo } from "../contract.js";
import { createProvider, demeterBlockfrostUrl, loadDemeterPorts, loadDeployment } from "../node.js";
import { OgmiosEvaluator, ogmiosEndpoint, scriptRejection } from "../ogmios.js";
import { chainTime, ProtocolSettings, protocolSettingsData } from "../settings.js";
import {
  claimParts,
  pausableVestingScript,
  spendPosition,
  type VestingDatum,
  vestingOutput,
  type VestingScript,
} from "../vesting.js";
import type { Category } from "./model.js";

const ADA = 1_000_000n;
const NETWORK = "preprod" as const;

type Outcome = { result: "accepted" | "rejected" | "error"; detail: string };

type Check = {
  id: string;
  title: string;
  category?: Category;
  property: string;
  /** "accepted" for the honest control, "rejected" for every attack. */
  expect: "accepted" | "rejected";
  build: (ctx: Ctx) => { parts: PartEntry[]; known: UTxO[] };
};

type Ctx = {
  script: VestingScript;
  settingsUtxo: UTxO;
  payerKeyHash: string;
  now: number;
};

/** A position that exists only in this evaluation, never on chain. */
function hypotheticalPosition(ctx: Ctx, tag: string, lovelace = 100n * ADA) {
  const datum: VestingDatum = {
    beneficiary: { kind: "key", hash: ctx.payerKeyHash },
    locker: { kind: "key", hash: ctx.payerKeyHash },
    vesting: [{ policyId: "", assetName: "", total: lovelace }],
    startTime: ctx.now - 600_000,
    endTime: ctx.now + 1_800_000,
    recoveryTime: ctx.now + 3_600_000,
  };
  const utxo: UTxO = {
    input: { txHash: createHash("sha256").update(`utxora-sentinel/${tag}`).digest("hex"), outputIndex: 0 },
    output: {
      address: ctx.script.address,
      amount: [{ unit: "lovelace", quantity: lovelace.toString() }],
      plutusData: serializeData(vestingDatumToData(datum), "Mesh"),
    },
  };
  return { utxo, datum };
}

/** A claim with hand-made continuations: what an attacker would write. */
function craftedClaim(ctx: Ctx, spent: UTxO[], continuations: PartEntry[], settings: UTxO): PartEntry[] {
  return [
    ...spent.map((utxo) => spendPosition(ctx.script, utxo, "claim")),
    ...continuations,
    guard.pubKey({ keyHash: ctx.payerKeyHash }),
    validity({ from: ctx.now }),
    referenceInput({ utxo: settings }),
  ];
}

const CHECKS: Check[] = [
  {
    id: "preprod-honest-claim",
    title: "Honest claim (control)",
    property: "A beneficiary can claim what has vested while the protocol is live.",
    expect: "accepted",
    build: (ctx) => {
      const p = hypotheticalPosition(ctx, "honest");
      return {
        parts: claimParts({ script: ctx.script, ...p, validFrom: ctx.now, settingsUtxo: ctx.settingsUtxo }),
        known: [p.utxo],
      };
    },
  },
  {
    id: "preprod-over-claim",
    title: "Unchecked Inputs: claim more than has vested",
    category: "unchecked-inputs",
    property: "A claim never removes more than what has vested.",
    expect: "rejected",
    build: (ctx) => {
      const p = hypotheticalPosition(ctx, "over-claim");
      const [owed] = requiredRemainder(p.datum, ctx.now);
      const short = [{ ...owed!, total: owed!.total - 10n * ADA }];
      return { parts: craftedClaim(ctx, [p.utxo], [vestingOutput(ctx.script, p.datum, short)], ctx.settingsUtxo), known: [p.utxo] };
    },
  },
  {
    id: "preprod-datum-hijacking",
    title: "Datum Hijacking: shorten the schedule on a claim",
    category: "datum-hijacking",
    property: "A claim never changes the datum of what stays locked.",
    expect: "rejected",
    build: (ctx) => {
      const p = hypotheticalPosition(ctx, "datum-hijacking");
      const rewritten = { ...p.datum, endTime: ctx.now + 1_000 };
      const out = vestingOutput(ctx.script, rewritten, requiredRemainder(p.datum, ctx.now));
      return { parts: craftedClaim(ctx, [p.utxo], [out], ctx.settingsUtxo), known: [p.utxo] };
    },
  },
  {
    id: "preprod-double-satisfaction",
    title: "Double Satisfaction: one remainder for two positions",
    category: "double-satisfaction",
    property: "Each spent position keeps its own remainder.",
    expect: "rejected",
    build: (ctx) => {
      const a = hypotheticalPosition(ctx, "double-satisfaction/a");
      const b = hypotheticalPosition(ctx, "double-satisfaction/b");
      const only = vestingOutput(ctx.script, a.datum, requiredRemainder(a.datum, ctx.now));
      return { parts: craftedClaim(ctx, [a.utxo, b.utxo], [only], ctx.settingsUtxo), known: [a.utxo, b.utxo] };
    },
  },
  {
    id: "preprod-forged-settings",
    title: "Missing UTxO Authentication: a Settings UTxO without the NFT",
    category: "missing-utxo-auth",
    property: "A Settings UTxO without the NFT is never accepted.",
    expect: "rejected",
    build: (ctx) => {
      const p = hypotheticalPosition(ctx, "forged-settings");
      const forged: UTxO = {
        input: { txHash: createHash("sha256").update("utxora-sentinel/settings/forged").digest("hex"), outputIndex: 0 },
        output: {
          address: ctx.settingsUtxo.output.address,
          amount: [{ unit: "lovelace", quantity: (3n * ADA).toString() }],
          plutusData: serializeData(mConStr0([protocolSettingsData(false), mConStr1([]), mConStr1([])]), "Mesh"),
        },
      };
      const out = vestingOutput(ctx.script, p.datum, requiredRemainder(p.datum, ctx.now));
      return { parts: craftedClaim(ctx, [p.utxo], [out], forged), known: [p.utxo, forged] };
    },
  },
];

async function evaluate(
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

async function main(): Promise<void> {
  const payer = process.argv[2];
  if (!payer) throw new Error("usage: sentinel-preprod <payerAddress>  (an address with a few tADA)");
  const payerKeyHash = deserializeAddress(payer).pubKeyHash;

  loadDemeterPorts();
  const url = demeterBlockfrostUrl(NETWORK);
  const ogmios = ogmiosEndpoint(NETWORK);
  if (!url || !ogmios) throw new Error("Needs Demeter Blockfrost and Ogmios ports for preprod in ../.env.demeter");
  const deployment = loadDeployment();
  if (!deployment) throw new Error("settings.json not found (the frontend's Deployment data)");

  const provider = createProvider({ kind: "blockfrost", url });
  const local = new TxBuilder({ network: NETWORK, provider });
  const node = new TxBuilder({ network: NETWORK, provider, evaluator: new OgmiosEvaluator(ogmios) });
  const settings = new ProtocolSettings({ provider, network: NETWORK, deployment, wallet: undefined as never });
  const script = pausableVestingScript(local, settings.ref);
  const state = await settings.read();
  const settingsUtxo = await findSettingsUtxo(provider, settings.ref);
  if (!settingsUtxo) throw new Error("Settings UTxO not found on chain");

  console.log(`Vesting script: ${script.hash}`);
  console.log(`Protocol:       ${state.paused ? "PAUSED" : "live"} (Settings ${settingsUtxo.input.txHash}#${settingsUtxo.input.outputIndex})`);
  console.log(`Evaluators:     Mesh local, and the Preprod node via Ogmios (${ogmios.source})\n`);

  const results = [];
  for (const check of CHECKS) {
    // Each check reads the chain's time afresh, so its validity range starts in the past.
    const ctx: Ctx = { script, settingsUtxo, payerKeyHash, now: await chainTime(provider) };
    const { parts, known } = check.build(ctx);
    const byLocal = await evaluate(local, parts, known, payer);
    const byNode = await evaluate(node, parts, known, payer);
    // A control on a paused protocol is expected to fail: the pause freezes claims.
    const expected = check.expect === "accepted" && state.paused ? "rejected" : check.expect;
    const verdict =
      byLocal.result === "error" || byNode.result === "error"
        ? "Execution Error"
        : byLocal.result !== byNode.result
          ? "Evaluators disagree"
          : byNode.result === expected
            ? check.expect === "accepted" ? "Control OK" : "Rejected"
            : check.expect === "accepted" ? "Control failed" : "Confirmed";
    results.push({ ...check, build: undefined, expected, local: byLocal, node: byNode, verdict });
    console.log(`${verdict.padEnd(20)} ${check.title}`);
    for (const [who, o] of [["local", byLocal], ["node ", byNode]] as const) {
      if (o.result !== "accepted") console.log(`  ${who}: ${o.result}: ${o.detail.split("\n")[0]!.slice(0, 160)}`);
    }
  }

  mkdirSync("../reports/sentinel", { recursive: true });
  writeFileSync(
    "../reports/sentinel/preprod-results.json",
    `${JSON.stringify(
      {
        executedAt: new Date().toISOString(),
        environment: "Cardano Preprod via Demeter",
        evaluators: ["MeshJS local (Scalus)", `Preprod node via Ogmios (${ogmios.source})`],
        note: "Nothing was signed or submitted; the attacked positions are hypothetical UTxOs, the Settings UTxO is real.",
        vestingScriptHash: script.hash,
        settingsUtxo: `${settingsUtxo.input.txHash}#${settingsUtxo.input.outputIndex}`,
        protocolPaused: state.paused,
        results,
      },
      null,
      2,
    )}\n`,
  );
  console.log("\nWrote ../reports/sentinel/preprod-results.json");
  if (results.some((r) => !["Control OK", "Rejected"].includes(r.verdict))) process.exit(1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
