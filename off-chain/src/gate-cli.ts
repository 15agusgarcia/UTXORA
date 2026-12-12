// `just gate-check <address> [--claim|--cancel [txHash#index]]
// [--tamper beneficiary|amount|recipient]`: the Security Gate on a real Preprod
// lock (default), or on a claim or cancel of one of <address>'s open positions,
// built from <address>'s UTxOs and never signed or submitted. A cancel is only
// honest after the position's recovery time. With --tamper, the transaction is built differently
// from what the user asked for, as a compromised builder or wallet would, and
// the Gate must block it.
//
// Always Preprod through Demeter (../.env.demeter): it ignores the devnet's
// INDEXER_URL and OGMIOS_URL.

import { existsSync, readFileSync } from "node:fs";

import { deserializeAddress, output, pubKeyAddress, serializeAddressObj, TxBuilder } from "@meshsdk/core";

import { findSettingsUtxo } from "./contract.js";
import { gate, type GateResult } from "./gate.js";
import { createProvider, demeterBlockfrostUrl, loadDemeterPorts } from "./node.js";
import { OgmiosEvaluator, scriptRejection } from "./ogmios.js";
import { ProtocolSettings } from "./settings.js";
import { cancelParts, claimParts, decodeVestingDatum, lockParts, pausableVestingScript, type VestingDatum } from "./vesting.js";

const TAMPERS = ["beneficiary", "amount", "recipient"] as const;
type Tamper = (typeof TAMPERS)[number];

const args = process.argv.slice(2);
const address = args.find((a) => a.startsWith("addr"));
const tamperAt = args.indexOf("--tamper");
const tamper = tamperAt >= 0 ? (args[tamperAt + 1] as Tamper) : undefined;
const action = args.includes("--claim") ? "claim" : args.includes("--cancel") ? "cancel" : "lock";
const only = args.find((a) => /^[0-9a-f]{64}#\d+$/.test(a));
if (!address || (tamper && !TAMPERS.includes(tamper)) || (action !== "lock" && tamper && tamper !== "recipient")) {
  console.error(`usage: gate-check <address> [--claim|--cancel [txHash#index]] [--tamper ${TAMPERS.join("|")}] (a claim or cancel can only be tampered with "recipient")`);
  process.exit(2);
}

loadDemeterPorts();
const url = demeterBlockfrostUrl("preprod");
const ogmiosUrl = (process.env.DEMETER_OGMIOS_PREPROD_URL ?? "").trim().replace(/^ws/, "http");
const ogmiosKey = (process.env.DEMETER_OGMIOS_PREPROD_KEY ?? "").trim();
if (!url || !ogmiosUrl) {
  console.error("Needs Demeter Blockfrost and Ogmios ports for Preprod in ../.env.demeter.");
  process.exit(1);
}
if (!existsSync("settings.json")) {
  console.error("settings.json not found: paste the frontend's Deployment data into off-chain/settings.json.");
  process.exit(1);
}
const deployment = JSON.parse(readFileSync("settings.json", "utf-8"));
const provider = createProvider({ kind: "blockfrost", url });
const settings = new ProtocolSettings({ provider, network: "preprod", deployment, wallet: undefined as never });
const script = pausableVestingScript(new TxBuilder({ network: "preprod", provider }), settings.ref);
const evaluator = new OgmiosEvaluator({ url: ogmiosUrl, apiKey: ogmiosKey, source: "Demeter" });

const me = deserializeAddress(address).pubKeyHash;
const { time } = await provider.fetchLatestBlock();
const now = time < 1e12 ? time * 1000 : time;
const asked: VestingDatum = {
  beneficiary: { kind: "key", hash: me },
  locker: { kind: "key", hash: me },
  vesting: [{ policyId: "", assetName: "", total: 5_000_000n }],
  startTime: now,
  endTime: now + 3_600_000,
  recoveryTime: now + 90_000_000,
};
// What is actually built: the asked-for lock, or a tampered one.
const STRANGER = serializeAddressObj(pubKeyAddress("00".repeat(28)), 0);
const extraStranger = tamper === "recipient" ? [output({ address: STRANGER, value: { lovelace: 3_000_000n } })] : [];
let position: { txHash: string; outputIndex: number } | undefined;
let positionDatum: VestingDatum | undefined;
let spendParts: ReturnType<typeof claimParts> | undefined;
if (action !== "lock") {
  const role = action === "claim" ? "beneficiary" : "locker";
  const settingsUtxo = await findSettingsUtxo(provider, settings.ref);
  if (!settingsUtxo) throw new Error("Settings UTxO not found on chain");
  const open = (await provider.fetchAddressUTxOs(script.address))
    .map((utxo: any) => ({ utxo, datum: decodeVestingDatum(utxo) }))
    .filter((p: any) => p.datum?.[role].hash === me)
    .filter((p: any) => !only || `${p.utxo.input.txHash}#${p.utxo.input.outputIndex}` === only);
  const found = open.find((p: any) => action === "claim" || now > p.datum.recoveryTime);
  if (!found) {
    console.error(open.length === 0 ? `No open position of this ${role} at the vesting script.` : "That position cannot be cancelled yet: its recovery time has not passed.");
    process.exit(1);
  }
  position = { txHash: found.utxo.input.txHash, outputIndex: found.utxo.input.outputIndex };
  positionDatum = found.datum as VestingDatum;
  const p = { script, utxo: found.utxo, datum: found.datum as VestingDatum, validFrom: now, settingsUtxo };
  spendParts = action === "claim" ? claimParts(p) : cancelParts(p);
}
const built = await new TxBuilder({ network: "preprod", provider }).build(
  spendParts
    ? [...spendParts, ...extraStranger]
    : tamper === "beneficiary"
    ? lockParts(script, { ...asked, beneficiary: { kind: "key", hash: "00".repeat(28) } })
    : tamper === "amount"
      ? lockParts(script, { ...asked, vesting: [{ policyId: "", assetName: "", total: 2_000_000n }] })
      : tamper === "recipient"
        ? [...lockParts(script, asked), output({ address: STRANGER, value: { lovelace: 3_000_000n } })]
        : lockParts(script, asked),
  { payer: address },
);

// The Gate reads the transaction from its bytes, as the frontend does.
const decoded = await new TxBuilder({ network: "preprod", provider }).fromCbor(built.tx);
const state = await settings.read();
// The intent is always what the user asked for.
const intent = position
  ? { kind: action as "claim" | "cancel", position, datum: positionDatum! }
  : { kind: "lock" as const, datum: asked };
const result: GateResult = await gate({
  tx: decoded,
  intent,
  script: { address: script.address, hash: script.hash },
  settingsUnit: settings.ref.policyId + settings.ref.tokenName,
  paused: state.paused,
  walletKeyHash: me,
  evaluate: async (cbor) => {
    try {
      await evaluator.evaluateTx(cbor);
      return { ok: true };
    } catch (e) {
      const why = scriptRejection(e);
      return why ? { ok: false, reason: why, scriptRejected: true } : { ok: false, reason: (e as Error).message, scriptRejected: false };
    }
  },
});

const MARK = { pass: "✓", fail: "✗", warn: "!", skip: "-" };
console.log(`Preprod via Demeter; protocol ${state.paused ? "PAUSED" : "live"}`);
console.log(`${action === "lock" ? "Lock of 5 ADA" : `${action[0]!.toUpperCase()}${action.slice(1)} of ${position!.txHash.slice(0, 12)}…#${position!.outputIndex}`} by ${address.slice(0, 24)}…${tamper ? `, tampered: ${tamper}` : ""} (not signed, not submitted)`);
console.log(`tx ${result.txHash}\n`);
for (const c of result.checks) console.log(`  ${MARK[c.status]} ${c.title}: ${c.detail}`);
console.log(`\nSecurity Gate: ${result.allowed ? "ALLOWED" : "BLOCKED"}`);
process.exitCode = tamper ? (result.allowed ? 1 : 0) : result.allowed ? 0 : 1;
