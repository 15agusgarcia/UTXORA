// Check that the vesting VALIDATOR, not the UI, refuses a claim while the
// protocol is paused. See ../../spec/vesting.md (invariant 1).
//
//   npx tsx src/paused-claim.ts <beneficiaryAddress> [txHash#index]
//
// For each position of the given beneficiary (or just the one named) it builds
// the honest claim transaction and lets the builder evaluate its scripts against
// the chain. Nothing is signed or submitted, so no key is needed: the
// beneficiary's address only pays the fee and collateral of the evaluated draft.
//
//   paused + evaluation fails  → PASS  (the validator rejects the claim)
//   paused + evaluation passes → FAIL  (the claim would go through)
//   live   + evaluation passes → control OK (the same tx is valid when live)
//
// It reads the Settings deployment from settings.json (the "Deployment data"
// JSON shown in the frontend). The chain connection follows the .env seam:
// INDEXER_URL (a local devnet), else DEMETER_API_KEY, else Koios' public tier.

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
  DEPLOYMENT_FILE,
  loadDeployment,
  type Network,
  resolveNetwork,
} from "./node.js";
import { ProtocolSettings } from "./settings.js";
import { claimParts, decodeVestingDatum, pausableVestingScript } from "./vesting.js";

type Fetcher = IFetcher & { fetchLatestBlock?: () => Promise<{ time: number }> };

async function connect(): Promise<{ provider: any; network: NetworkInput }> {
  for (const path of ["../.env", ".env.local", ".env"]) {
    if (existsSync(path)) loadDotenv({ path, override: false });
  }
  const network = (process.env.CARDANO_NETWORK ?? "preprod") as Network;
  const indexerUrl = (process.env.INDEXER_URL ?? "").trim();
  if (indexerUrl) {
    const config = { kind: "yaci" as const, url: indexerUrl };
    const provider = createProvider(config);
    const env = { network, networkId: 0 as const, provider: config, mnemonic: [] };
    return { provider, network: await resolveNetwork(env, provider) };
  }
  const demeter = (process.env.DEMETER_API_KEY ?? "").trim();
  if (demeter) {
    const url = `https://${demeter}.cardano-${network}.blockfrost-m1.demeter.run/api/v0`;
    return { provider: createProvider({ kind: "blockfrost", url }), network };
  }
  if (network === "mainnet") throw new Error("Refusing to fall back to a public provider on mainnet");
  // By network name, with no token: given a URL, Mesh sends "Bearer undefined",
  // Koios refuses it and fetchAddressUTxOs silently returns [].
  const Provider = KoiosProvider as unknown as new (network: string) => KoiosProvider;
  return { provider: new Provider(network), network };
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
  const [payer, only] = process.argv.slice(2);
  if (!payer) throw new Error("usage: paused-claim <beneficiaryAddress> [txHash#index]");
  const keyHash = deserializeAddress(payer).pubKeyHash;

  const deployment = loadDeployment();
  if (!deployment) {
    throw new Error(
      `${DEPLOYMENT_FILE} not found. Paste the frontend's "Deployment data (public)" JSON into ` +
        `off-chain/${DEPLOYMENT_FILE}.`,
    );
  }

  const { provider, network } = await connect();
  // Reading only: no wallet is needed (the frontend does the same).
  const settings = new ProtocolSettings({ provider, network, deployment, wallet: undefined as never });
  const script = pausableVestingScript(new TxBuilder({ network, provider }), settings.ref);
  const state = await settings.read();
  const settingsUtxo = await findSettingsUtxo(provider, settings.ref);
  if (!settingsUtxo) throw new Error("Settings UTxO not found on chain");

  console.log(`Vesting script: ${script.address}`);
  console.log(`Protocol:       ${state.paused ? "PAUSED" : "live"}`);

  const positions = (await provider.fetchAddressUTxOs(script.address) as UTxO[])
    .map((utxo) => ({ utxo, datum: decodeVestingDatum(utxo) }))
    .filter((p) => p.datum?.beneficiary.hash === keyHash)
    .filter((p) => !only || `${p.utxo.input.txHash}#${p.utxo.input.outputIndex}` === only);
  if (positions.length === 0) throw new Error("No position for this beneficiary at the vesting script");

  let failed = false;
  for (const { utxo, datum } of positions) {
    const id = `${utxo.input.txHash}#${utxo.input.outputIndex}`;
    const parts = claimParts({
      script,
      utxo,
      datum: datum!,
      validFrom: await chainNow(provider),
      settingsUtxo,
    });
    let outcome: "accepted" | "rejected";
    let detail = "";
    try {
      // build() evaluates the scripts; the result is never signed or submitted.
      await new TxBuilder({ network, provider }).build(parts, { payer });
      outcome = "accepted";
    } catch (error) {
      if (!TxError.is(error, "EVALUATION_FAILED")) {
        // Anything else (no funds, provider error…) says nothing about the validator.
        throw new Error(`${id}: could not evaluate the claim: ${short(String((error as Error)?.message ?? error))}`);
      }
      outcome = "rejected";
      detail = short((error as Error).message);
    }

    const verdict = state.paused
      ? outcome === "rejected" ? "PASS  validator rejected the claim" : "FAIL  claim would go through while paused"
      : outcome === "accepted" ? "control OK  claim is valid while live" : "control FAILED  claim rejected while live";
    if (verdict.startsWith("FAIL") || verdict.startsWith("control FAILED")) failed = true;
    console.log(`\n${id}\n  ${verdict}`);
    if (detail) console.log(`  ${detail}`);
  }
  if (!state.paused) console.log("\nPause the protocol and run this again to test the rejection.");
  if (failed) process.exit(1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
