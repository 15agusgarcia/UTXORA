// Shared plumbing for the Sentinel lab: devnet actors, the lab's scripts and
// the verifier that turns an executed transaction into a verdict.
// See ../../../spec/sentinel.md.

import {
  applyParamsToScript,
  deserializeAddress,
  MeshWallet,
  type NetworkInput,
  resolveScriptHash,
  TxBuilder,
  TxError,
  type UTxO,
  YaciProvider,
} from "@meshsdk/core";

import { bundledBlueprint, LANGUAGE_VERSION } from "../contract.js";
import { resolveNetwork, waitForTx } from "../node.js";

import type { Variant, Verdict } from "./model.js";

export type { Variant, Verdict };
export const VARIANTS: Variant[] = ["vulnerable", "fixed"];

/** One attack against one variant, with the evidence behind its verdict. */
export type Finding = {
  verdict: Verdict;
  /** The honest transaction that must work for the verdict to mean anything. */
  controlTx?: string;
  setupTxs: string[];
  attackTxs: string[];
  expected: string;
  observed: string;
};

export type Actor = { wallet: MeshWallet; address: string; keyHash: string };

export type Lab = {
  provider: YaciProvider;
  network: NetworkInput;
  admin: Actor;
  user: Actor;
  attacker: Actor;
};

export type LabScript = {
  code: string;
  version: typeof LANGUAGE_VERSION;
  hash: string;
  address: string;
};

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function createActor(provider: YaciProvider): Promise<Actor> {
  const brewed = MeshWallet.brew();
  const words = Array.isArray(brewed) ? brewed : String(brewed).split(" ");
  const wallet = new MeshWallet({
    networkId: 0,
    fetcher: provider,
    submitter: provider,
    key: { type: "mnemonic", words },
  });
  await wallet.init();
  const address = await wallet.getChangeAddress();
  return { wallet, address, keyHash: deserializeAddress(address).pubKeyHash };
}

/** Throwaway wallets funded by the devnet faucet. Devnet only. */
export async function createLab(indexerUrl: string, adminUrl: string): Promise<Lab> {
  const provider = new YaciProvider(indexerUrl, adminUrl);
  const admin = await createActor(provider);
  const user = await createActor(provider);
  const attacker = await createActor(provider);
  for (const actor of [admin, user, attacker]) {
    // Top-ups are in ADA: a small one for collateral, large ones to spend.
    for (const ada of ["10", "1000", "1000"]) {
      await provider.addressTopup(actor.address, ada);
    }
    for (let i = 0; (await provider.fetchAddressUTxOs(actor.address)).length < 3; i++) {
      if (i > 60) throw new Error("the devnet faucet did not fund a wallet");
      await sleep(1000);
    }
  }
  const network = await resolveNetwork(
    {
      network: "preview",
      networkId: 0,
      provider: { kind: "yaci", url: indexerUrl, adminUrl },
      mnemonic: [],
    },
    provider,
  );
  return { provider, network, admin, user, attacker };
}

export function builderFor(lab: Lab): TxBuilder {
  return new TxBuilder({ network: lab.network, provider: lab.provider });
}

/** A lab validator from the blueprint, with its parameters applied. */
export function labScript(
  lab: Lab,
  variant: Variant,
  name: string,
  params: string[] = [],
  /** Compiled code to use instead of the blueprint's (a proposed patch). */
  compiledCode?: string,
): LabScript {
  const title = `${variant}/${name}.${name}.spend`;
  const validator = bundledBlueprint?.validators.find((v) => v.title === title);
  if (!compiledCode && !validator) throw new Error(`"${title}" not in the blueprint: run \`just build\``);
  const code = applyParamsToScript(compiledCode ?? validator!.compiledCode, params);
  return {
    code,
    version: LANGUAGE_VERSION,
    hash: resolveScriptHash(code, LANGUAGE_VERSION),
    address: builderFor(lab).scriptAddress({ code, version: LANGUAGE_VERSION }),
  };
}

/** Build, sign with the payer, submit and wait. Returns the tx hash. */
export async function send(
  lab: Lab,
  payer: Actor,
  parts: Parameters<TxBuilder["build"]>[0],
): Promise<string> {
  const built = await builderFor(lab).build(parts, { payer: payer.wallet });
  await built.sign();
  await built.submit();
  await waitForTx(lab.provider, built.txHash);
  return built.txHash;
}

/** Output `index` of a transaction already on chain. */
export async function outputAt(lab: Lab, txHash: string, index: number): Promise<UTxO> {
  const utxos = await lab.provider.fetchUTxOs(txHash);
  const utxo = utxos.find((u) => u.input.outputIndex === index);
  if (!utxo) throw new Error(`output ${txHash}#${index} not found`);
  return utxo;
}

/** The outputs of `txHash` that are still unspent at `address`. */
export async function unspentAt(lab: Lab, address: string, txHash: string): Promise<UTxO[]> {
  const utxos = await lab.provider.fetchAddressUTxOs(address);
  return utxos.filter((u) => u.input.txHash === txHash);
}

export function totalLovelace(utxos: UTxO[]): bigint {
  return utxos
    .flatMap((u) => u.output.amount)
    .filter((a) => a.unit === "lovelace")
    .reduce((sum, a) => sum + BigInt(a.quantity), 0n);
}

const describeError = (error: unknown): string => {
  const text = error instanceof Error ? error.message : String(error);
  return text.length > 600 ? `${text.slice(0, 600)}…` : text;
};

/**
 * Run one attack. Only an executed attack whose effect is then read back from
 * the chain is "Confirmed". Only a failed script evaluation is "Rejected": any
 * other failure says nothing about the validator.
 */
export async function verify(run: {
  expected: string;
  /** Locks the UTxOs and runs the honest transaction; returns its hash. */
  control: (setupTxs: string[]) => Promise<string>;
  /** Locks fresh UTxOs for the attack. */
  setup: (setupTxs: string[]) => Promise<void>;
  /** Sends the adversarial transaction(s). */
  attack: (attackTxs: string[]) => Promise<void>;
  /** Reads the chain and says whether the invariant is broken. */
  check: () => Promise<{ violated: boolean; observed: string }>;
}): Promise<Finding> {
  const finding: Finding = {
    verdict: "Execution Error",
    setupTxs: [],
    attackTxs: [],
    expected: run.expected,
    observed: "",
  };
  try {
    finding.controlTx = await run.control(finding.setupTxs);
    await run.setup(finding.setupTxs);
  } catch (error) {
    finding.observed = `setup or control failed: ${describeError(error)}`;
    return finding;
  }
  try {
    await run.attack(finding.attackTxs);
  } catch (error) {
    const rejected = TxError.is(error, "EVALUATION_FAILED");
    finding.verdict = rejected ? "Rejected" : "Execution Error";
    finding.observed = describeError(error);
    return finding;
  }
  try {
    const { violated, observed } = await run.check();
    finding.verdict = violated ? "Confirmed" : "Inconclusive";
    finding.observed = observed;
  } catch (error) {
    finding.observed = `could not check the invariant: ${describeError(error)}`;
  }
  return finding;
}
