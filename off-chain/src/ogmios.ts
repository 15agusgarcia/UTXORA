// Script evaluation by a Cardano node, through Ogmios' JSON-RPC over HTTP.
// A Mesh `IEvaluator`: give it to a TxBuilder (`evaluator: new OgmiosEvaluator(...)`)
// and the build's execution units come from the node, not a local evaluator.
//
// Only a script failure reported by the node becomes a ScriptEvaluationError
// (Ogmios error 3010). Anything else (network, unknown inputs, a malformed
// transaction) is a plain Error, so it is never mistaken for a validator
// rejection. See `scriptRejection` below.

import { existsSync } from "node:fs";

import {
  type IEvaluator,
  ScriptEvaluationError,
  type ScriptFailure,
  TxError,
  type UTxO,
} from "@meshsdk/core";

import { loadDemeterPorts, type Network } from "./node.js";

export type OgmiosEndpoint = { url: string; apiKey?: string; source: string };

/**
 * Where to reach Ogmios, following the .env seam: OGMIOS_URL (a local provider)
 * wins, else the Demeter Ogmios port for `network` from ../.env.demeter.
 */
export function ogmiosEndpoint(network: Network): OgmiosEndpoint | undefined {
  const local = (process.env.OGMIOS_URL ?? "").trim();
  if (local) return { url: local.replace(/^ws/, "http"), source: "OGMIOS_URL" };
  if (existsSync("../.env.demeter")) loadDemeterPorts();
  const net = network.toUpperCase();
  const url = (process.env[`DEMETER_OGMIOS_${net}_URL`] ?? "").trim();
  const apiKey = (process.env[`DEMETER_OGMIOS_${net}_KEY`] ?? "").trim();
  if (!url || !apiKey) return undefined;
  return { url: url.replace(/^ws/, "http"), apiKey, source: "Demeter" };
}

type OgmiosValue = Record<string, Record<string, number | bigint>>;

/** A Mesh UTxO in Ogmios v6's form, with its inline datum or datum hash. */
export function toOgmiosUtxo(utxo: UTxO) {
  // Ogmios needs a reference script's language, which a Mesh UTxO does not
  // carry; refuse rather than send a script it would misread.
  if (utxo.output.scriptRef) {
    throw new Error(`toOgmiosUtxo: ${utxo.input.txHash}#${utxo.input.outputIndex} has a reference script, not supported yet`);
  }
  const value: OgmiosValue = {};
  for (const { unit, quantity } of utxo.output.amount) {
    if (unit === "lovelace") {
      value.ada = { lovelace: BigInt(quantity) };
    } else {
      const policy = unit.slice(0, 56);
      (value[policy] ??= {})[unit.slice(56)] = BigInt(quantity);
    }
  }
  return {
    transaction: { id: utxo.input.txHash },
    index: utxo.input.outputIndex,
    address: utxo.output.address,
    value,
    ...(utxo.output.plutusData ? { datum: utxo.output.plutusData } : {}),
    ...(!utxo.output.plutusData && utxo.output.dataHash ? { datumHash: utxo.output.dataHash } : {}),
  };
}

// JSON with bigints as plain numbers (Ogmios reads quantities as integers).
const toJson = (body: unknown) =>
  JSON.stringify(body, (_k, v) => (typeof v === "bigint" ? `__big__${v}` : v)).replace(
    /"__big__(\d+)"/g,
    "$1",
  );

type OgmiosFailure = {
  validator: { index: number; purpose: string };
  error: { code: number; message: string; data?: { validationError?: string; traces?: string[] } };
};

const TAGS: Record<string, ScriptFailure["tag"]> = {
  spend: "SPEND",
  mint: "MINT",
  publish: "CERT",
  withdraw: "REWARD",
  vote: "VOTE",
  propose: "PROPOSE",
};

export class OgmiosEvaluator implements IEvaluator {
  constructor(private readonly endpoint: OgmiosEndpoint) {}

  async evaluateTx(tx: string, additionalUtxos: UTxO[] = []) {
    const response = await fetch(this.endpoint.url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(this.endpoint.apiKey ? { "dmtr-api-key": this.endpoint.apiKey } : {}),
      },
      body: toJson({
        jsonrpc: "2.0",
        method: "evaluateTransaction",
        params: {
          transaction: { cbor: tx },
          ...(additionalUtxos.length ? { additionalUtxo: additionalUtxos.map(toOgmiosUtxo) } : {}),
        },
      }),
    });
    // JSON-RPC errors (a failed script among them) come with HTTP 400: read the body.
    const text = await response.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error(`Ogmios answered HTTP ${response.status}: ${text.slice(0, 200)}`);
    }
    const answer = parsed as {
      result?: { validator: { index: number; purpose: string }; budget: { memory: number; cpu: number } }[];
      error?: { code: number; message: string; data?: unknown };
    };
    if (answer.result) {
      return answer.result.map((r) => ({
        index: r.validator.index,
        tag: TAGS[r.validator.purpose] ?? "SPEND",
        budget: { mem: r.budget.memory, steps: r.budget.cpu },
      }));
    }
    const error = answer.error ?? { code: 0, message: "no result and no error" };
    if (error.code === 3010 && Array.isArray(error.data)) {
      const failures = (error.data as OgmiosFailure[]).map((f) => ({
        tag: TAGS[f.validator.purpose] ?? "SPEND",
        index: f.validator.index,
        message: f.error.data?.validationError ?? f.error.message,
        logs: f.error.data?.traces ?? [],
      }));
      throw new ScriptEvaluationError(`node evaluation failed: ${error.message}`, failures);
    }
    throw new Error(`Ogmios error ${error.code}: ${error.message} ${JSON.stringify(error.data ?? "")}`);
  }
}

/**
 * The validator's reason when `error` is a script rejection (a failed script,
 * from any evaluator); undefined when the build failed for any other reason.
 */
export function scriptRejection(error: unknown): string | undefined {
  if (!TxError.is(error, "EVALUATION_FAILED")) return undefined;
  const cause = (error as { cause?: unknown }).cause;
  // The builder's failures name the part; an evaluator's own cause has them too.
  const details = (error as { details?: { failures?: ScriptFailure[] } }).details?.failures ?? [];
  const failures = details.length ? details : ScriptEvaluationError.is(cause) ? cause.failures : [];
  if (failures.length === 0 && !ScriptEvaluationError.is(cause)) return undefined;
  const message = error instanceof Error ? error.message : String(error);
  const reasons = failures.map(
    (f) => `${f.tag}[${f.index}]: ${f.message}${f.logs.length ? ` (traces: ${f.logs.join(" | ")})` : ""}`,
  );
  return [message, ...reasons].join("\n");
}
