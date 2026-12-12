// Sentinel Monitoring on hand-made chain history: an honest lock, claim and
// cancel raise nothing; each way of breaking the protocol raises its alert.

import { type VestingDatum, vestingDatumToData } from "@contracts-library/meshjs";
import { mConStr0, mConStr1, pubKeyAddress, scriptAddress, serializeAddressObj, serializeData } from "@meshsdk/core";
import type { TransactionInfo, UTxO } from "@meshsdk/core";
import { describe, expect, it } from "vitest";

import { monitor, type MonitorInput } from "./monitor.js";
import { protocolSettingsData } from "./settings.js";

const BENEFICIARY = "62e56d61a9245e43e32722ff362b88872b2c1603583e08da71100ca6";
const STRANGER = "11".repeat(28);
const addr = (hash: string, script = false) => serializeAddressObj(script ? scriptAddress(hash) : pubKeyAddress(hash), 0);
const SCRIPT = addr("1368ee61c9446a444b78a282ad1ed8959b99988ff5962f97ac13eb04", true);
const SETTINGS_ADDR = addr("23326edceb0eeb50e4405b6c8fdabcf4de5368121ea2c966b767d29c", true);
const UNIT = "aa".repeat(28) + "bb";
const WALLET = addr(BENEFICIARY);

const T0 = 1_800_000_000_000;
const datum: VestingDatum = {
  beneficiary: { kind: "key", hash: BENEFICIARY },
  locker: { kind: "key", hash: BENEFICIARY },
  vesting: [{ policyId: "", assetName: "", total: 10_000_000n }],
  startTime: T0,
  endTime: T0 + 3_600_000,
  recoveryTime: T0 + 7_200_000,
};
const cbor = (d: VestingDatum) => serializeData(vestingDatumToData(d));
const settingsCbor = (paused: boolean) => serializeData(mConStr0([protocolSettingsData(paused), mConStr1([]), mConStr1([])]));

const utxo = (hash: string, i: number, address: string, lovelace: bigint, plutusData?: string, extra: { unit: string; quantity: string }[] = []): UTxO => ({
  input: { txHash: hash, outputIndex: i },
  output: { address, amount: [{ unit: "lovelace", quantity: String(lovelace) }, ...extra], plutusData },
});
const tx = (hash: string, blockTimeMs: number, inputs: UTxO[], outputs: UTxO[], over: Partial<TransactionInfo> = {}): TransactionInfo =>
  ({ hash, blockTime: blockTimeMs / 1000, index: 0, block: "", slot: "", fees: "0", size: 0, deposit: "0", invalidBefore: "", invalidAfter: "", inputs, outputs, ...over }) as TransactionInfo;

const settingsTx = (hash: string, ms: number, paused: boolean) =>
  tx(hash, ms, [], [utxo(hash, 0, SETTINGS_ADDR, 2_000_000n, settingsCbor(paused), [{ unit: UNIT, quantity: "1" }])]);

const LOCK = tx("a1".repeat(32), T0 - 60_000, [utxo("ee".repeat(32), 0, WALLET, 50_000_000n)], [utxo("a1".repeat(32), 0, SCRIPT, 10_000_000n, cbor(datum)), utxo("a1".repeat(32), 1, WALLET, 39_000_000n)]);
const lockedUtxo = LOCK.outputs[0]!;
const MID = T0 + 1_800_000; // half way: 5 ADA vested

const claim = (over: { out?: UTxO[]; time?: number; hash?: string } = {}) =>
  tx(over.hash ?? "b2".repeat(32), over.time ?? MID, [lockedUtxo, utxo("ee".repeat(32), 1, WALLET, 5_000_000n)], over.out ?? [utxo("b2".repeat(32), 0, SCRIPT, 5_000_000n, cbor(datum)), utxo("b2".repeat(32), 1, WALLET, 9_700_000n)]);

const run = (scriptTxs: TransactionInfo[], settingsTxs: TransactionInfo[] = [settingsTx("c0".repeat(32), T0 - 120_000, false)]) =>
  monitor({ script: { address: SCRIPT }, settings: { address: SETTINGS_ADDR, unit: UNIT }, scriptTxs, settingsTxs } satisfies MonitorInput);
const ids = (r: ReturnType<typeof run>) => r.alerts.map((a) => a.id);

describe("monitor", () => {
  it("raises nothing for an honest lock and claim", () => {
    const r = run([LOCK, claim()]);
    expect(r.events.map((e) => e.kind)).toEqual(["lock", "claim"]);
    expect(r.alerts).toEqual([]);
    expect(r.paused).toBe(false);
  });

  it("raises nothing for a cancel after the recovery time", () => {
    const cancel = tx("d3".repeat(32), T0 + 9_000_000, [lockedUtxo], [utxo("d3".repeat(32), 0, WALLET, 9_700_000n)]);
    const r = run([LOCK, cancel]);
    expect(r.events.map((e) => e.kind)).toEqual(["lock", "cancel"]);
    expect(r.alerts).toEqual([]);
  });

  it("flags more than the vested amount leaving the script", () => {
    expect(ids(run([LOCK, claim({ out: [utxo("b2".repeat(32), 0, SCRIPT, 2_000_000n, cbor(datum)), utxo("b2".repeat(32), 1, WALLET, 12_000_000n)] })]))).toContain("over-withdrawn");
  });

  it("flags a continuing output with another datum", () => {
    const hijacked = { ...datum, beneficiary: { kind: "key" as const, hash: STRANGER } };
    expect(ids(run([LOCK, claim({ out: [utxo("b2".repeat(32), 0, SCRIPT, 5_000_000n, cbor(hijacked)), utxo("b2".repeat(32), 1, WALLET, 9_700_000n)] })]))).toContain("datum-changed");
  });

  it("flags a spend made while the protocol was paused, and only then", () => {
    const history = [settingsTx("c0".repeat(32), T0 - 120_000, false), settingsTx("c1".repeat(32), T0 + 600_000, true)];
    expect(ids(run([LOCK, claim({ time: T0 + 700_000 })], history))).toContain("paused");
    expect(ids(run([LOCK, claim({ time: T0 + 500_000 })], history))).not.toContain("paused");
    const r = run([LOCK], history);
    expect(r.paused).toBe(true);
    expect(r.events.map((e) => e.kind)).toEqual(["lock", "pause"]);
  });

  it("warns about funds sent to an address that is not a party", () => {
    const out = [utxo("b2".repeat(32), 0, SCRIPT, 5_000_000n, cbor(datum)), utxo("b2".repeat(32), 1, addr(STRANGER), 5_000_000n)];
    const r = run([LOCK, claim({ out })]);
    expect(ids(r)).toContain("stranger");
    expect(r.alerts.find((a) => a.id === "stranger")?.severity).toBe("warn");
  });

  it("warns about funds locked without a valid datum", () => {
    const stray = tx("e4".repeat(32), T0, [utxo("ee".repeat(32), 0, WALLET, 9_000_000n)], [utxo("e4".repeat(32), 0, SCRIPT, 5_000_000n)]);
    const r = run([stray]);
    expect(r.events[0]?.kind).toBe("stray");
    expect(ids(r)).toEqual(["no-datum"]);
  });

  it("ignores a transaction whose script failed", () => {
    expect(run([LOCK, { ...claim({ out: [] }), validContract: false }]).events.map((e) => e.kind)).toEqual(["lock"]);
  });

  it("reads Blockfrost's raw shape and ignores reference inputs and collateral", () => {
    const raw = (u: UTxO, extra: Record<string, unknown> = {}) => ({
      address: u.output.address,
      amount: u.output.amount,
      tx_hash: u.input.txHash,
      output_index: u.input.outputIndex,
      inline_datum: u.output.plutusData ?? null,
      reference: false,
      collateral: false,
      ...extra,
    });
    // The settings UTxO is a reference input here; a script UTxO as a reference must not count as spent.
    const claimRaw = {
      ...claim(),
      inputs: [raw(lockedUtxo), raw(settingsTx("c0".repeat(32), 0, false).outputs[0]!, { reference: true }), raw(lockedUtxo, { reference: true, collateral: true })],
      outputs: claim().outputs.map((o) => raw(o)),
    } as unknown as TransactionInfo;
    const r = run([{ ...LOCK, outputs: LOCK.outputs.map((o) => raw(o)) } as unknown as TransactionInfo, claimRaw]);
    expect(r.events.map((e) => e.kind)).toEqual(["lock", "claim"]);
    expect(r.alerts).toEqual([]);
  });
});
