// The Security Gate on hand-made transactions: an honest claim, cancel and
// lock pass; each attack Sentinel knows about the vesting protocol is blocked
// before signing. No network: the transactions are plain decoded data.

import { type VestingDatum, vestingDatumToData } from "@contracts-library/meshjs";
import { type BuiltTxData, serializeData, serializeAddressObj, pubKeyAddress, scriptAddress } from "@meshsdk/core";
import { describe, expect, it } from "vitest";

import { gate, type GateInput } from "./gate.js";

const WALLET = "62e56d61a9245e43e32722ff362b88872b2c1603583e08da71100ca6";
const OTHER = "11".repeat(28);
const SCRIPT_HASH = "1368ee61c9446a444b78a282ad1ed8959b99988ff5962f97ac13eb04";
const SETTINGS = "23326edceb0eeb50e4405b6c8fdabcf4de5368121ea2c966b767d29c" + "aa";

const addr = (hash: string, script = false) =>
  serializeAddressObj(script ? scriptAddress(hash) : pubKeyAddress(hash), 0);
const WALLET_ADDR = addr(WALLET);
const OTHER_ADDR = addr(OTHER);
const SCRIPT_ADDR = addr(SCRIPT_HASH, true);

const T0 = 1_800_000_000_000;
const datum: VestingDatum = {
  beneficiary: { kind: "key", hash: WALLET },
  locker: { kind: "key", hash: WALLET },
  vesting: [{ policyId: "", assetName: "", total: 10_000_000n }],
  startTime: T0,
  endTime: T0 + 3_600_000,
  recoveryTime: T0 + 7_200_000,
};
const cbor = (d: VestingDatum) => serializeData(vestingDatumToData(d));
const inline = (d: VestingDatum) => ({ type: "inline" as const, data: { type: "CBOR" as const, content: cbor(d) } });
const position = { txHash: "ab".repeat(32), outputIndex: 0 };
const FEE = 300_000n;

const utxo = (txHash: string, outputIndex: number, address: string, lovelace: bigint, extra: object = {}) => ({
  txHash,
  outputIndex,
  address,
  value: { lovelace },
  ...extra,
});

/** A claim at half the schedule: 5 ADA vested, 5 ADA stay locked. */
function claimTx(over: Partial<BuiltTxData> = {}): BuiltTxData {
  return {
    tx: "84a0",
    txHash: "cd".repeat(32),
    fee: FEE,
    inputs: [utxo(position.txHash, 0, SCRIPT_ADDR, 10_000_000n, { datum: inline(datum) }), utxo("ee".repeat(32), 1, WALLET_ADDR, 5_000_000n)],
    referenceInputs: [{ ...utxo("ff".repeat(32), 0, addr(OTHER, true), 2_000_000n), value: { lovelace: 2_000_000n, [SETTINGS]: 1n } }],
    outputs: [utxo("cd".repeat(32), 0, SCRIPT_ADDR, 5_000_000n, { datum: inline(datum) }), utxo("cd".repeat(32), 1, WALLET_ADDR, 10_000_000n - FEE)],
    signers: { keyHashes: [WALLET], keys: [], byronAddresses: [] },
    validity: { from: T0 + 1_800_000 },
    redeemers: [{ tag: "SPEND", index: 0, exUnits: { mem: 1n, steps: 1n }, data: "d87980" }],
    ...over,
  } as unknown as BuiltTxData;
}

const base = (tx: BuiltTxData, extra: Partial<GateInput> = {}): GateInput => ({
  tx,
  intent: { kind: "claim", position, datum },
  script: { address: SCRIPT_ADDR, hash: SCRIPT_HASH },
  settingsUnit: SETTINGS,
  paused: false,
  walletKeyHash: WALLET,
  ...extra,
});
const failed = async (input: GateInput) =>
  (await gate(input)).checks.filter((c) => c.status === "fail").map((c) => c.id);

describe("gate: claim", () => {
  it("passes an honest claim", async () => {
    const r = await gate(base(claimTx()));
    expect(r.checks.filter((c) => c.status === "fail")).toEqual([]);
    expect(r.allowed).toBe(true);
  });

  it("blocks a claim while paused (invariant 1)", async () => {
    expect(await failed(base(claimTx(), { paused: true }))).toEqual(["protocol-state"]);
  });

  it("blocks a forged Settings without the NFT (invariant 2)", async () => {
    const tx = claimTx({ referenceInputs: [utxo("ff".repeat(32), 0, OTHER_ADDR, 2_000_000n)] as never });
    expect(await failed(base(tx))).toEqual(["settings-reference"]);
  });

  it("blocks taking more than has vested (invariant 3)", async () => {
    const tx = claimTx({
      outputs: [utxo("cd".repeat(32), 0, SCRIPT_ADDR, 4_000_000n, { datum: inline(datum) }), utxo("cd".repeat(32), 1, WALLET_ADDR, 11_000_000n - FEE)] as never,
    });
    expect(await failed(base(tx))).toEqual(["remainder"]);
  });

  it("blocks a remainder whose datum was rewritten (invariant 4)", async () => {
    const shortened = { ...datum, endTime: T0 + 60_000 };
    const tx = claimTx({
      outputs: [utxo("cd".repeat(32), 0, SCRIPT_ADDR, 5_000_000n, { datum: inline(shortened) }), utxo("cd".repeat(32), 1, WALLET_ADDR, 10_000_000n - FEE)] as never,
    });
    expect(await failed(base(tx))).toEqual(["datum-continuity"]);
  });

  it("blocks two positions sharing one remainder (invariant 5)", async () => {
    const second = utxo("ac".repeat(32), 0, SCRIPT_ADDR, 10_000_000n, { datum: inline(datum) });
    const honest = claimTx();
    const tx = claimTx({ inputs: [...honest.inputs, second] as never });
    expect(await failed(base(tx))).toContain("script-inputs");
  });

  it("blocks an output that pays a third party", async () => {
    const tx = claimTx({
      outputs: [utxo("cd".repeat(32), 0, SCRIPT_ADDR, 5_000_000n, { datum: inline(datum) }), utxo("cd".repeat(32), 1, OTHER_ADDR, 10_000_000n - FEE)] as never,
    });
    expect(await failed(base(tx))).toEqual(expect.arrayContaining(["recipients", "net-flow"]));
  });

  it("blocks a claim by a wallet that is not the beneficiary", async () => {
    expect(await failed(base(claimTx(), { walletKeyHash: OTHER }))).toContain("signer");
  });

  it("fails on a script rejection by the node, warns when the node is unreachable", async () => {
    const rejected = await gate(base(claimTx(), { evaluate: async () => ({ ok: false, reason: "Spend[0] failed", scriptRejected: true }) }));
    expect(rejected.allowed).toBe(false);
    const down = await gate(base(claimTx(), { evaluate: async () => { throw new Error("ECONNREFUSED"); } }));
    expect(down.allowed).toBe(true);
    expect(down.checks.find((c) => c.id === "node-evaluation")!.status).toBe("warn");
  });
});

describe("gate: cancel and lock", () => {
  it("passes an honest cancel", async () => {
    const tx = claimTx({ outputs: [utxo("cd".repeat(32), 0, WALLET_ADDR, 15_000_000n - FEE)] as never, validity: { from: T0 + 8_000_000 } });
    const r = await gate(base(tx, { intent: { kind: "cancel", position, datum } }));
    expect(r.checks.filter((c) => c.status === "fail")).toEqual([]);
  });

  const lockTx = (d: VestingDatum, lovelace = 10_000_000n): BuiltTxData =>
    ({
      tx: "84a0",
      txHash: "cd".repeat(32),
      fee: FEE,
      inputs: [utxo("ee".repeat(32), 1, WALLET_ADDR, 20_000_000n)],
      referenceInputs: [],
      outputs: [utxo("cd".repeat(32), 0, SCRIPT_ADDR, lovelace, { datum: inline(d) }), utxo("cd".repeat(32), 1, WALLET_ADDR, 20_000_000n - lovelace - FEE)],
      signers: { keyHashes: [WALLET], keys: [], byronAddresses: [] },
      redeemers: [],
    }) as unknown as BuiltTxData;
  const lock = (tx: BuiltTxData, paused = false) => base(tx, { intent: { kind: "lock", datum }, paused });

  it("passes an honest lock, and only warns while paused", async () => {
    expect((await gate(lock(lockTx(datum)))).checks.filter((c) => c.status === "fail")).toEqual([]);
    const paused = await gate(lock(lockTx(datum), true));
    expect(paused.allowed).toBe(true);
    expect(paused.checks.find((c) => c.id === "protocol-state")!.status).toBe("warn");
  });

  it("blocks a lock whose datum names another beneficiary", async () => {
    const swapped = { ...datum, beneficiary: { kind: "key" as const, hash: OTHER } };
    expect(await failed(lock(lockTx(swapped)))).toEqual(["locked-output"]);
  });

  it("blocks a lock that holds less than the datum's total", async () => {
    expect(await failed(lock(lockTx(datum, 5_000_000n)))).toEqual(expect.arrayContaining(["locked-output"]));
  });
});
