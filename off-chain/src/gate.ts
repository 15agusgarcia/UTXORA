// The Pre-Transaction Security Gate: checks a transaction against the
// protocol's rules (spec/vesting.md) before it is signed. It reads the
// transaction as decoded from its bytes (`TxBuilder.fromCbor`), not the parts
// the app meant to build, so it also catches a tampered builder or wallet.
//
// It is a second line of defence, not a replacement for the validator: a
// transaction it passes can still fail on chain, and the validator still
// enforces every rule. Browser-safe: no Node imports.

import { requiredRemainder, type VestingDatum } from "@contracts-library/meshjs";
import { deserializeAddress } from "@meshsdk/core";
import type { BuiltTxData, OutputDatum } from "@meshsdk/core";

import { decodeVestingDatum } from "./vesting.js";

export type CheckStatus = "pass" | "fail" | "warn" | "skip";

export type GateCheck = {
  id: string;
  title: string;
  status: CheckStatus;
  detail: string;
  /** The spec/vesting.md invariant the check enforces, when there is one. */
  invariant?: number;
};

export type GateResult = {
  txHash: string;
  /** False when any check failed: the transaction must not be signed. */
  allowed: boolean;
  checks: GateCheck[];
  checkedAt: string;
};

export type OutRef = { txHash: string; outputIndex: number };

export type Intent =
  | { kind: "lock"; datum: VestingDatum }
  | { kind: "claim" | "cancel"; position: OutRef; datum: VestingDatum };

/** What the node says of the transaction's scripts. */
export type NodeVerdict = { ok: true } | { ok: false; reason: string; scriptRejected: boolean };

export type GateInput = {
  tx: BuiltTxData;
  intent: Intent;
  /** The vesting script of this deployment. */
  script: { address: string; hash: string };
  /** The Settings NFT of this deployment: unit = policyId + assetName. */
  settingsUnit: string;
  /** The protocol state read from the chain just before the check. */
  paused: boolean;
  /** The signing wallet's payment key hash. */
  walletKeyHash: string;
  /** Above this fee, a warning. Default 3 ADA. */
  maxFee?: bigint;
  /** Evaluation by the node (Ogmios); left out, the check is skipped. */
  evaluate?: (txCbor: string) => Promise<NodeVerdict>;
};

type Value = Record<string, bigint>;

const unitOf = (policyId: string, assetName: string) => (policyId === "" ? "lovelace" : policyId + assetName);
const ada = (lovelace: bigint) => `${(Number(lovelace) / 1e6).toLocaleString("en-US", { maximumFractionDigits: 6 })} ADA`;
const ref = (u: OutRef) => `${u.txHash.slice(0, 10)}…#${u.outputIndex}`;
const same = (a: OutRef, b: OutRef) => a.txHash === b.txHash && a.outputIndex === b.outputIndex;

/** The payment key hash of an address, or undefined for a script or Byron address. */
function keyOf(address: string): string | undefined {
  try {
    return deserializeAddress(address).pubKeyHash || undefined;
  } catch {
    return undefined;
  }
}

function valueOf(assets: Readonly<Record<string, bigint>>): Value {
  return Object.fromEntries(Object.entries(assets).filter(([, q]) => q !== 0n));
}

function datumOf(u: { datum?: OutputDatum }): string | undefined {
  return u.datum?.type === "inline" ? u.datum.data.content : undefined;
}

/** Decode an output's inline VestingDatum through the same decoder the app uses. */
function vestingDatum(u: { datum?: OutputDatum }): VestingDatum | undefined {
  const content = datumOf(u);
  if (!content) return undefined;
  return decodeVestingDatum({ input: { txHash: "", outputIndex: 0 }, output: { address: "", amount: [], plutusData: content } });
}

function sameDatum(a: VestingDatum, b: VestingDatum): boolean {
  const s = (d: VestingDatum) =>
    JSON.stringify(d, (_, v) => (typeof v === "bigint" ? v.toString() : v));
  return s(a) === s(b);
}

export async function gate(input: GateInput): Promise<GateResult> {
  const { tx, intent, script } = input;
  const checks: GateCheck[] = [];
  const add = (c: GateCheck) => checks.push(c);

  const scriptInputs = tx.inputs.filter((u) => u.address === script.address);
  const scriptOutputs = tx.outputs.filter((o) => o.address === script.address);
  const signers = new Set(tx.signers.keyHashes);

  // 1. Protocol state (invariant 1)
  if (intent.kind === "lock") {
    add({
      id: "protocol-state",
      title: "Protocol state",
      status: input.paused ? "warn" : "pass",
      detail: input.paused
        ? "The protocol is paused: the funds can be locked, but nothing can be claimed or cancelled until it is unpaused."
        : "The protocol is live.",
      invariant: 1,
    });
  } else {
    add({
      id: "protocol-state",
      title: "Protocol state",
      status: input.paused ? "fail" : "pass",
      detail: input.paused
        ? `The protocol is paused: a ${intent.kind} would be rejected by the validator. Not signing it.`
        : "The protocol is live.",
      invariant: 1,
    });
  }

  // 2. The Settings reference input (invariant 2)
  if (intent.kind !== "lock") {
    const genuine = tx.referenceInputs.filter((u) => (u.value[input.settingsUnit] ?? 0n) === 1n);
    add({
      id: "settings-reference",
      title: "Settings is authentic",
      status: genuine.length === 1 ? "pass" : "fail",
      detail:
        genuine.length === 1
          ? `The reference input ${ref(genuine[0]!)} holds this deployment's Settings NFT.`
          : genuine.length === 0
            ? "No reference input holds this deployment's Settings NFT: the pause flag would come from a UTxO anyone can create."
            : "More than one reference input holds the Settings NFT, which should not exist.",
      invariant: 2,
    });
  }

  // 3. Which vesting positions are spent (invariant 5)
  if (intent.kind === "lock") {
    add({
      id: "script-inputs",
      title: "No vesting position is spent",
      status: scriptInputs.length === 0 ? "pass" : "fail",
      detail:
        scriptInputs.length === 0
          ? "A lock spends nothing from the vesting script."
          : `The transaction also spends ${scriptInputs.map(ref).join(", ")} from the vesting script.`,
    });
  } else {
    const onlyIntended = scriptInputs.length === 1 && same(scriptInputs[0]!, intent.position);
    add({
      id: "script-inputs",
      title: "Exactly the chosen position is spent",
      status: onlyIntended ? "pass" : "fail",
      detail: onlyIntended
        ? `Spends ${ref(intent.position)} and no other position.`
        : `Expected only ${ref(intent.position)}; the transaction spends ${scriptInputs.map(ref).join(", ") || "none"}. ` +
          "Several positions in one transaction could share one remainder output (double satisfaction).",
      invariant: 5,
    });
  }

  // 4. What goes back to the script (invariants 3 and 4), or what is locked
  if (intent.kind === "lock") {
    const out = scriptOutputs[0];
    const locked = out ? vestingDatum(out) : undefined;
    const total = intent.datum.vesting.reduce<Value>((v, a) => ({ ...v, [unitOf(a.policyId, a.assetName)]: a.total }), {});
    const problems: string[] = [];
    if (scriptOutputs.length !== 1) problems.push(`expected one output to the vesting script, found ${scriptOutputs.length}`);
    else if (!datumOf(out!)) problems.push("the output has no inline datum, so the funds could never be spent");
    else if (!locked) problems.push("the output's datum is not a VestingDatum, so the funds could never be spent");
    else if (!sameDatum(locked, intent.datum)) problems.push("the datum differs from the one asked for (beneficiary, locker or schedule)");
    if (locked && !(locked.startTime < locked.endTime && locked.endTime < locked.recoveryTime)) {
      problems.push("the schedule is not start < end < recovery");
    }
    if (out) {
      for (const [unit, q] of Object.entries(total)) {
        if ((out.value[unit] ?? 0n) < q) problems.push(`the output holds less ${unit} than the datum's total`);
      }
    }
    add({
      id: "locked-output",
      title: "The lock matches what you asked for",
      status: problems.length ? "fail" : "pass",
      detail: problems.length
        ? `${problems.join("; ")}.`
        : `One output to the vesting script with the asked-for datum and ${ada(total.lovelace ?? 0n)}.`,
    });
  } else if (intent.kind === "claim") {
    const validFrom = tx.validity?.from;
    if (validFrom === undefined) {
      add({ id: "remainder", title: "What stays locked", status: "fail", detail: "No validity start: what has vested cannot be computed.", invariant: 3 });
    } else {
      const required = requiredRemainder(intent.datum, validFrom).reduce<Value>(
        (v, a) => ({ ...v, [unitOf(a.policyId, a.assetName)]: a.total }),
        {},
      );
      const needsRemainder = Object.values(required).some((q) => q > 0n);
      const problems: string[] = [];
      if (needsRemainder && scriptOutputs.length !== 1) {
        problems.push(`expected one remainder output to the vesting script, found ${scriptOutputs.length}`);
      }
      const out = scriptOutputs[0];
      if (needsRemainder && out) {
        for (const [unit, q] of Object.entries(required)) {
          if ((out.value[unit] ?? 0n) < q) problems.push(`the remainder holds ${ada(out.value[unit] ?? 0n)} of ${unit}, under the ${ada(q)} that must stay locked`);
        }
      }
      add({
        id: "remainder",
        title: "No more than what has vested leaves",
        status: problems.length ? "fail" : "pass",
        detail: problems.length
          ? `${problems.join("; ")}.`
          : needsRemainder
            ? `${ada(required.lovelace ?? 0n)} stays locked, as the schedule requires at ${new Date(validFrom).toISOString()}.`
            : "Everything has vested: nothing needs to stay locked.",
        invariant: 3,
      });
      if (needsRemainder && out) {
        const spent = tx.inputs.find((u) => same(u, intent.position));
        const before = spent ? datumOf(spent) : undefined;
        const after = datumOf(out);
        add({
          id: "datum-continuity",
          title: "The datum of what stays locked is unchanged",
          status: before !== undefined && before === after ? "pass" : "fail",
          detail:
            before !== undefined && before === after
              ? "The remainder carries the spent position's datum, byte for byte."
              : "The remainder's datum differs from the spent position's: the beneficiary, locker or schedule would change (datum hijacking).",
          invariant: 4,
        });
      }
    }
  } else {
    add({
      id: "remainder",
      title: "Nothing is sent back to the script",
      status: scriptOutputs.length === 0 ? "pass" : "warn",
      detail:
        scriptOutputs.length === 0
          ? "A cancel returns what is left to the locker."
          : `${scriptOutputs.length} output(s) go to the vesting script, which a cancel does not need.`,
    });
  }

  // 5. Who must sign
  const needed = intent.kind === "claim" ? intent.datum.beneficiary : intent.kind === "cancel" ? intent.datum.locker : undefined;
  if (needed) {
    const ok = needed.kind === "key" && signers.has(needed.hash) && needed.hash === input.walletKeyHash;
    add({
      id: "signer",
      title: `Signed by the ${intent.kind === "claim" ? "beneficiary" : "locker"}`,
      status: ok ? "pass" : "fail",
      detail: ok
        ? `Your wallet is the ${intent.kind === "claim" ? "beneficiary" : "locker"} and is a required signer.`
        : `The position's ${intent.kind === "claim" ? "beneficiary" : "locker"} is not your wallet, or is not required to sign.`,
    });
  }

  // 6. Where the value goes: only to your wallet and the vesting script
  const others = tx.outputs.filter((o) => o.address !== script.address && keyOf(o.address) !== input.walletKeyHash);
  add({
    id: "recipients",
    title: "Funds go only to your wallet and the script",
    status: others.length === 0 ? "pass" : "fail",
    detail:
      others.length === 0
        ? "No output pays a third party."
        : `${others.length} output(s) pay another address: ${others.map((o) => `${o.address.slice(0, 20)}… ${ada(o.value.lovelace)}`).join(", ")}.`,
  });

  // 7. What you receive
  const fromWallet = tx.inputs.filter((u) => keyOf(u.address) === input.walletKeyHash).reduce((s, u) => s + u.value.lovelace, 0n);
  const toWallet = tx.outputs.filter((o) => keyOf(o.address) === input.walletKeyHash).reduce((s, o) => s + o.value.lovelace, 0n);
  const net = toWallet - fromWallet;
  const expected =
    intent.kind === "lock"
      ? -(intent.datum.vesting.find((a) => a.policyId === "")?.total ?? 0n) - tx.fee
      : (() => {
          const spent = tx.inputs.find((u) => same(u, intent.position));
          const back = scriptOutputs.reduce((s, o) => s + o.value.lovelace, 0n);
          return (spent?.value.lovelace ?? 0n) - back - tx.fee;
        })();
  add({
    id: "net-flow",
    title: "Your balance changes as expected",
    status: net === expected ? "pass" : "fail",
    detail:
      net === expected
        ? `Your wallet ${net >= 0n ? "receives" : "pays"} ${ada(net >= 0n ? net : -net)}, fee included.`
        : `Your wallet's balance would change by ${ada(net)}, expected ${ada(expected)}.`,
  });

  // 8. Fee
  const maxFee = input.maxFee ?? 3_000_000n;
  add({
    id: "fee",
    title: "Fee",
    status: tx.fee <= maxFee ? "pass" : "warn",
    detail: `${ada(tx.fee)}${tx.fee > maxFee ? `, above ${ada(maxFee)}` : ""}.`,
  });

  // 9. The node's evaluation
  if (!input.evaluate || (intent.kind === "lock" && tx.redeemers.length === 0)) {
    add({
      id: "node-evaluation",
      title: "Evaluated by a Preprod node",
      status: "skip",
      detail: input.evaluate ? "No script runs in a lock." : "No node evaluator configured.",
    });
  } else {
    const v = await input.evaluate(tx.tx).catch(
      (e): NodeVerdict => ({ ok: false, reason: e instanceof Error ? e.message : String(e), scriptRejected: false }),
    );
    add({
      id: "node-evaluation",
      title: "Evaluated by a Preprod node",
      // A node that cannot be reached is a warning; a script that fails is a failure.
      status: v.ok ? "pass" : v.scriptRejected ? "fail" : "warn",
      detail: v.ok ? "Every script passes on the node (Ogmios)." : v.scriptRejected ? `The validator rejects it: ${v.reason}` : `Could not evaluate: ${v.reason}`,
    });
  }

  return {
    txHash: tx.txHash,
    allowed: !checks.some((c) => c.status === "fail"),
    checks,
    checkedAt: new Date().toISOString(),
  };
}
