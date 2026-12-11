// UTXORA pausable vesting: off-chain side of on-chain/validators/vesting.ak.
// See ../../spec/vesting.md. Like ./contract.ts it has no Node-only
// dependencies, so a frontend can import it.
//
// Datum encoding and the schedule math come from contracts-library; the script
// is our own, so the transaction parts are assembled here. Only key
// beneficiaries and lockers are supported.

import {
  claimRedeemer,
  cancelRedeemer,
  requiredRemainder,
  type VestingDatum,
  vestingDatumToData,
} from "@contracts-library/meshjs";
import {
  applyParamsToScript,
  deserializeDatum,
  guard,
  output,
  referenceInput,
  resolveScriptHash,
  spend,
  type TxBuilder,
  type UTxO,
  validity,
} from "@meshsdk/core";

import { bundledBlueprint, LANGUAGE_VERSION, type SettingsRef } from "./contract.js";

export type { VestingDatum };

export type VestingScript = {
  code: string;
  version: typeof LANGUAGE_VERSION;
  hash: string;
  address: string;
};

/** The vesting script bound to one Settings instance. */
export function pausableVestingScript(
  builder: TxBuilder,
  settings: SettingsRef,
): VestingScript {
  const validator = bundledBlueprint?.validators.find(
    (v) => v.title === "vesting.pausable_vesting.spend",
  );
  if (!validator) throw new Error("vesting validator not in the blueprint: run `just build`");
  const code = applyParamsToScript(validator.compiledCode, [
    settings.policyId,
    settings.tokenName,
  ]);
  return {
    code,
    version: LANGUAGE_VERSION,
    hash: resolveScriptHash(code, LANGUAGE_VERSION),
    address: builder.scriptAddress({ code, version: LANGUAGE_VERSION }),
  };
}

const keyHashOf = (credential: VestingDatum["beneficiary"]): string => {
  if (credential.kind !== "key") throw new Error("only key credentials are supported");
  return credential.hash;
};

/** The assets a list of vested entries stands for. */
function valueOf(entries: VestingDatum["vesting"]): Record<string, bigint> {
  return Object.fromEntries(
    entries.map((a) => [a.policyId === "" ? "lovelace" : a.policyId + a.assetName, a.total]),
  );
}

/** An output holding `entries` under `datum` at the vesting script. */
export function vestingOutput(
  script: VestingScript,
  datum: VestingDatum,
  entries: VestingDatum["vesting"] = datum.vesting,
) {
  return output({
    address: script.address,
    value: valueOf(entries),
    datum: { type: "inline", data: vestingDatumToData(datum) },
  });
}

/** Lock the whole bundle. The validator does not check this, so we do. */
export function lockParts(script: VestingScript, datum: VestingDatum) {
  if (!(datum.startTime < datum.endTime && datum.endTime < datum.recoveryTime)) {
    throw new Error("require startTime < endTime < recoveryTime");
  }
  return [vestingOutput(script, datum)];
}

/** Spend one position with `Claim` or `Cancel`. */
export function spendPosition(
  script: VestingScript,
  utxo: UTxO,
  action: "claim" | "cancel",
) {
  return spend.plutus({
    utxo,
    script: { code: script.code, version: script.version },
    redeemer: { data: action === "claim" ? claimRedeemer() : cancelRedeemer() },
  });
}

/**
 * Claim what has vested at `validFrom` (POSIX ms, the chain's "now"). The
 * remainder goes back to the script; the claimed part goes to the payer.
 */
export function claimParts(p: {
  script: VestingScript;
  utxo: UTxO;
  datum: VestingDatum;
  validFrom: number;
  settingsUtxo: UTxO;
}) {
  const remainder = requiredRemainder(p.datum, p.validFrom);
  return [
    spendPosition(p.script, p.utxo, "claim"),
    ...(remainder.length > 0 ? [vestingOutput(p.script, p.datum, remainder)] : []),
    guard.pubKey({ keyHash: keyHashOf(p.datum.beneficiary) }),
    validity({ from: p.validFrom }),
    referenceInput({ utxo: p.settingsUtxo }),
  ];
}

/** The locker recovers what is left, after `recoveryTime`. */
export function cancelParts(p: {
  script: VestingScript;
  utxo: UTxO;
  datum: VestingDatum;
  validFrom: number;
  settingsUtxo: UTxO;
}) {
  return [
    spendPosition(p.script, p.utxo, "cancel"),
    guard.pubKey({ keyHash: keyHashOf(p.datum.locker) }),
    validity({ from: p.validFrom }),
    referenceInput({ utxo: p.settingsUtxo }),
  ];
}

/** Decode the inline VestingDatum of `utxo`; undefined if it holds anything else. */
export function decodeVestingDatum(utxo: UTxO): VestingDatum | undefined {
  if (!utxo.output.plutusData) return undefined;
  try {
    const f = deserializeDatum<any>(utxo.output.plutusData).fields;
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
