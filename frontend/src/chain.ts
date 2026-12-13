// Everything the app needs from the chain: provider, wallet and vesting data.

import type { VestingDatum } from "@contracts-library/meshjs";
import {
  BlockfrostProvider,
  deserializeAddress,
  deserializeDatum,
  KoiosProvider,
  TxBuilder,
  type UTxO,
} from "@meshsdk/core";
import type { NodeVerdict } from "utxora-off-chain";

export const NETWORK = "preprod" as const;

declare const __CHAIN_SOURCE__: "demeter" | "koios";
declare const __OGMIOS__: boolean;
declare const __HOSTED__: boolean;

/** Which provider the dev server proxies: a Demeter port when configured, else Koios. */
export const CHAIN_SOURCE = __CHAIN_SOURCE__;

export type Provider = BlockfrostProvider | KoiosProvider;

export function createProvider(token: string): Provider {
  // The hosted site has no server: the browser calls Koios directly. Mesh
  // sends no Authorization header when no token is given.
  if (__HOSTED__) return token.trim() ? new KoiosProvider(NETWORK, token.trim()) : new KoiosProvider(NETWORK);
  // Demeter's Blockfrost API through the server proxy, which adds the key.
  if (CHAIN_SOURCE === "demeter") return new BlockfrostProvider("/blockfrost");
  // A base URL plus a token works at runtime but is not in Mesh's types. The
  // server proxy drops an empty token (see vite.config.ts).
  const Provider = KoiosProvider as unknown as new (url: string, token: string) => KoiosProvider;
  return new Provider(`${window.location.origin}/koios`, token.trim());
}

type Cip30Entry = { name: string; icon?: string; enable: () => Promise<any> };

export function installedWallets(): { id: string; name: string }[] {
  const cardano: Record<string, Cip30Entry> = (window as any).cardano ?? {};
  return Object.entries(cardano)
    .filter(([, w]) => typeof w?.enable === "function")
    .map(([id, w]) => ({ id, name: w.name ?? id }));
}

export type Wallet = { api: any; address: string; keyHash: string };

export async function connectWallet(id: string, provider: Provider): Promise<Wallet> {
  const api = await (window as any).cardano[id].enable();
  if ((await api.getNetworkId()) !== 0) {
    throw new Error("The wallet is on mainnet. Switch it to Preprod.");
  }
  const builder = new TxBuilder({ network: NETWORK, provider });
  const { changeAddress } = await builder.readPayer(api);
  return { api, address: changeAddress, keyHash: deserializeAddress(changeAddress).pubKeyHash };
}

/** The chain's "now" in POSIX ms, from the latest block. */
export async function chainNow(provider: Provider): Promise<number> {
  const { time } = await provider.fetchLatestBlock();
  return time < 1e12 ? time * 1000 : time;
}

export type Position = { utxo: UTxO; datum: VestingDatum };

/** Decode a VestingDatum; undefined if the UTxO holds something else. */
function decode(utxo: UTxO): VestingDatum | undefined {
  try {
    const f = deserializeDatum<any>(utxo.output.plutusData!).fields;
    const credential = (c: any) => ({
      kind: Number(c.constructor) === 0 ? ("key" as const) : ("script" as const),
      hash: c.fields[0].bytes as string,
    });
    return {
      beneficiary: credential(f[0]),
      locker: credential(f[1]),
      vesting: f[2].list.map((a: any) => ({
        policyId: a.fields[0].bytes,
        assetName: a.fields[1].bytes,
        total: BigInt(a.fields[2].int),
      })),
      startTime: Number(f[3].int),
      endTime: Number(f[4].int),
      recoveryTime: Number(f[5].int),
    };
  } catch {
    return undefined;
  }
}

export async function fetchPositions(provider: Provider, address: string): Promise<Position[]> {
  const utxos = await provider.fetchAddressUTxOs(address);
  return utxos.flatMap((utxo) => {
    const datum = utxo.output.plutusData ? decode(utxo) : undefined;
    return datum ? [{ utxo, datum }] : [];
  });
}

/**
 * The Security Gate's node evaluation: a Preprod node (Ogmios, through the dev
 * server's /ogmios proxy) runs the transaction's scripts. Undefined when no
 * Ogmios port is configured.
 */
export const nodeEvaluator: ((txCbor: string) => Promise<NodeVerdict>) | undefined = __OGMIOS__
  ? async (txCbor) => {
      const response = await fetch("/ogmios", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "evaluateTransaction", params: { transaction: { cbor: txCbor } } }),
      });
      // JSON-RPC errors, a failed script among them, come with HTTP 400.
      const answer = (await response.json().catch(() => ({}))) as {
        result?: unknown[];
        error?: { code: number; message: string; data?: { validator?: { index: number; purpose: string }; error?: { message?: string; data?: { validationError?: string } } }[] };
      };
      if (answer.result) return { ok: true };
      const e = answer.error;
      if (!e) return { ok: false, reason: `HTTP ${response.status}`, scriptRejected: false };
      if (e.code === 3010 && Array.isArray(e.data)) {
        const why = e.data
          .map((f) => `${f.validator?.purpose ?? "?"}[${f.validator?.index ?? "?"}]: ${f.error?.data?.validationError ?? f.error?.message ?? "failed"}`)
          .join("; ");
        return { ok: false, reason: why, scriptRejected: true };
      }
      return { ok: false, reason: `Ogmios ${e.code}: ${e.message}`, scriptRejected: false };
    }
  : undefined;


/**
 * Blockfrost answers 404 for an address that has never held anything (a
 * deployed instance whose vesting script has not received funds yet). That is
 * an empty history, not a failure; anything else is rethrown.
 */
export async function orEmpty<T>(read: Promise<T[]>): Promise<T[]> {
  try {
    return await read;
  } catch (e) {
    const text = e instanceof Error ? e.message : typeof e === "string" ? e : JSON.stringify(e);
    if (/"status":\s*404|not been found|not found/i.test(text)) return [];
    throw e;
  }
}
