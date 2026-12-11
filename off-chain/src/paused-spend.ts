// Check that the vesting VALIDATOR, not the UI, refuses a claim or a cancel
// while the protocol is paused. See ../../spec/vesting.md (invariant 1).
//
//   npx tsx src/paused-spend.ts claim  <beneficiaryAddress> [txHash#index]
//   npx tsx src/paused-spend.ts cancel <lockerAddress>      [txHash#index]
//
// For each position of the given beneficiary (claim) or locker (cancel), or
// just the one named, it builds the honest transaction and lets the builder
// evaluate its scripts against the chain. Nothing is signed or submitted, so no
// key is needed: the address only pays the fee and collateral of the draft.
// A cancel is only honest after the position's recovery_time, so positions not
// yet recoverable are skipped.
//
//   paused + evaluation fails  → PASS  (the validator rejects it)
//   paused + evaluation passes → FAIL  (it would go through)
//   live   + evaluation passes → control OK (the same tx is valid when live)
//
// It reads the Settings deployment from settings.json (the "Deployment data"
// JSON shown in the frontend). The chain connection follows the .env seam:
// INDEXER_URL (a local devnet), else a Demeter port (../.env.demeter or
// DEMETER_API_KEY), else Koios' public tier.

import { existsSync } from "node:fs";

import { config as loadDotenv } from "dotenv";
import {
  deserializeAddress,
  type IFetcher,
  KoiosProvider,
  type NetworkInput,
  TxBuilder,
  TxError,
  type UTxO,
} from "@meshsdk/core";

import { findSettingsUtxo } from "./contract.js";
import {
  createProvider,
  demeterBlockfrostUrl,
  DEPLOYMENT_FILE,
  loadDemeterPorts,
  loadDeployment,
  type Network,
  resolveNetwork,
} from "./node.js";
import { ProtocolSettings } from "./settings.js";
import { cancelParts, claimParts, decodeVestingDatum, pausableVestingScript } from "./vesting.js";

type Fetcher = IFetcher & { fetchLatestBlock?: () => Promise<{ time: number }> };

async function connect(): Promise<{ provider: any; network: NetworkInput; source: string }> {
  for (const path of ["../.env", ".env.local", ".env"]) {
    if (existsSync(path)) loadDotenv({ path, override: false });
  }
  const network = (process.env.CARDANO_NETWORK ?? "preprod") as Network;
  const indexerUrl = (process.env.INDEXER_URL ?? "").trim();
  if (indexerUrl) {
    const config = { kind: "yaci" as const, url: indexerUrl };
    const provider = createProvider(config);
    const env = { network, networkId: 0 as const, provider: config, mnemonic: [] };
    return { provider, network: await resolveNetwork(env, provider), source: "local devnet" };
  }
  loadDemeterPorts();
  const url = demeterBlockfrostUrl(network);
  if (url) return { provider: createProvider({ kind: "blockfrost", url }), network, source: "Demeter (Blockfrost API)" };
  if (network === "mainnet") throw new Error("Refusing to fall back to a public provider on mainnet");
  // By network name, with no token: given a URL, Mesh sends "Bearer undefined",
  // Koios refuses it and fetchAddressUTxOs silently returns [].
  const Provider = KoiosProvider as unknown as new (network: string) => KoiosProvider;
  return { provider: new Provider(network), network, source: "Koios public tier" };
}

/** The chain's "now" in POSIX ms: the validity range must start in the past. */
async function chainNow(provider: Fetcher): Promise<number> {
  if (provider.fetchLatestBlock) {
    const { time } = await provider.fetchLatestBlock();
    return time < 1e12 ? time * 1000 : time;
  }
  const block = await provider.get("blocks/latest");
  return Number(block.time) * 1000;
}

const short = (text: string) => (text.length > 400 ? `${text.slice(0, 400)}…` : text);

async function main(): Promise<void> {
  const [action, payer, only] = process.argv.slice(2);
  if ((action !== "claim" && action !== "cancel") || !payer) {
    throw new Error("usage: paused-spend <claim|cancel> <address> [txHash#index]");
  }
  const role = action === "claim" ? "beneficiary" : "locker";
  const keyHash = deserializeAddress(payer).pubKeyHash;

  const deployment = loadDeployment();
  if (!deployment) {
    throw new Error(
      `${DEPLOYMENT_FILE} not found. Paste the frontend's "Deployment data (public)" JSON into ` +
        `off-chain/${DEPLOYMENT_FILE}.`,
    );
  }

  const { provider, network, source } = await connect();
  // Reading only: no wallet is needed (the frontend does the same).
  const settings = new ProtocolSettings({ provider, network, deployment, wallet: undefined as never });
  const script = pausableVestingScript(new TxBuilder({ network, provider }), settings.ref);
  const state = await settings.read();
  const settingsUtxo = await findSettingsUtxo(provider, settings.ref);
  if (!settingsUtxo) throw new Error("Settings UTxO not found on chain");

  console.log(`Chain:          ${network === "preprod" || network === "preview" ? network : "devnet"} via ${source}`);
  console.log(`Vesting script: ${script.address}`);
  console.log(`Protocol:       ${state.paused ? "PAUSED" : "live"}`);

  const positions = (await provider.fetchAddressUTxOs(script.address) as UTxO[])
    .map((utxo) => ({ utxo, datum: decodeVestingDatum(utxo) }))
    .filter((p) => p.datum?.[role].hash === keyHash)
    .filter((p) => !only || `${p.utxo.input.txHash}#${p.utxo.input.outputIndex}` === only);
  if (positions.length === 0) throw new Error(`No position for this ${role} at the vesting script`);

  let failed = false;
  let tested = 0;
  for (const { utxo, datum } of positions) {
    const id = `${utxo.input.txHash}#${utxo.input.outputIndex}`;
    const validFrom = await chainNow(provider);
    if (action === "cancel" && validFrom <= datum!.recoveryTime) {
      console.log(`\n${id}\n  skipped  recoverable only after ${new Date(datum!.recoveryTime).toLocaleString()}`);
      continue;
    }
    tested++;
    const p = { script, utxo, datum: datum!, validFrom, settingsUtxo };
    const parts = action === "claim" ? claimParts(p) : cancelParts(p);
    let outcome: "accepted" | "rejected";
    let detail = "";
    try {
      // build() evaluates the scripts; the result is never signed or submitted.
      await new TxBuilder({ network, provider }).build(parts, { payer });
      outcome = "accepted";
    } catch (error) {
      if (!TxError.is(error, "EVALUATION_FAILED")) {
        // Anything else (no funds, provider error…) says nothing about the validator.
        throw new Error(`${id}: could not evaluate the ${action}: ${short(String((error as Error)?.message ?? error))}`);
      }
      outcome = "rejected";
      detail = short((error as Error).message);
    }

    const verdict = state.paused
      ? outcome === "rejected" ? `PASS  validator rejected the ${action}` : `FAIL  ${action} would go through while paused`
      : outcome === "accepted" ? `control OK  ${action} is valid while live` : `control FAILED  ${action} rejected while live`;
    if (verdict.startsWith("FAIL") || verdict.startsWith("control FAILED")) failed = true;
    console.log(`\n${id}\n  ${verdict}`);
    if (detail) console.log(`  ${detail}`);
  }
  if (tested === 0) throw new Error(`No position can be tested with ${action} yet`);
  if (!state.paused) console.log("\nPause the protocol and run this again to test the rejection.");
  if (failed) process.exit(1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
