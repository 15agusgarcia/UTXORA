// The four attacks, as real transactions. Each scenario runs an honest control
// first, then the attack, then reads the chain. See ../../../spec/sentinel.md.

import {
  type Data,
  ForgeScript,
  guard,
  mConStr0,
  mConStr1,
  mint,
  output,
  referenceInput,
  resolveScriptHash,
  spend,
  stringToHex,
  type UTxO,
} from "@meshsdk/core";

import {
  type Actor,
  type Finding,
  type Lab,
  type LabScript,
  labScript,
  outputAt,
  send,
  totalLovelace,
  unspentAt,
  type Variant,
  verify,
} from "./lab.js";

export type ScenarioResult = Finding & { scriptHash: string };

export type Scenario = {
  id: string;
  title: string;
  run: (lab: Lab, variant: Variant) => Promise<ScenarioResult>;
};

const ADA = 1_000_000n;


const lockedAt = (script: LabScript, lovelace: bigint, data: Data) =>
  output({
    address: script.address,
    value: { lovelace },
    datum: { type: "inline", data },
  });

const spendFrom = (script: LabScript, utxo: UTxO, data: Data = mConStr0([])) =>
  spend.plutus({
    utxo,
    script: { code: script.code, version: script.version },
    redeemer: { data },
  });

const signedBy = (actor: Actor) => guard.pubKey({ keyHash: actor.keyHash });

const datumHijacking: Scenario = {
  id: "datum-hijacking",
  title: "Datum Hijacking",
  async run(lab, variant) {
    const vault = labScript(lab, variant, "datum_hijacking");
    const ownedBy = (actor: Actor) => mConStr0([actor.keyHash]);
    const deposit = (utxo: UTxO, payer: Actor, owner: Actor, lovelace: bigint) =>
      send(lab, payer, [spendFrom(vault, utxo), lockedAt(vault, lovelace, ownedBy(owner))]);
    const lock = async (txs: string[]) => {
      const tx = await send(lab, lab.user, [lockedAt(vault, 10n * ADA, ownedBy(lab.user))]);
      txs.push(tx);
      return outputAt(lab, tx, 0);
    };

    let target: UTxO;
    let hijackTx = "";
    const finding = await verify({
      expected: "A deposit cannot change the owner of the vault.",
      control: async (txs) => deposit(await lock(txs), lab.user, lab.user, 11n * ADA),
      setup: async (txs) => {
        target = await lock(txs);
      },
      attack: async (txs) => {
        hijackTx = await deposit(target, lab.attacker, lab.attacker, 10n * ADA);
        txs.push(hijackTx);
        txs.push(
          await send(lab, lab.attacker, [
            spendFrom(vault, await outputAt(lab, hijackTx, 0), mConStr1([])),
            signedBy(lab.attacker),
          ]),
        );
      },
      check: async () => {
        const left = await unspentAt(lab, vault.address, hijackTx);
        return {
          violated: left.length === 0,
          observed:
            "The attacker rewrote the owner and then withdrew the 10 ADA the user had locked.",
        };
      },
    });
    return { ...finding, scriptHash: vault.hash };
  },
};

const missingUtxoAuth: Scenario = {
  id: "missing-utxo-auth",
  title: "Missing UTxO Authentication",
  async run(lab, variant) {
    const policy = ForgeScript.withOneSignature(lab.admin.address);
    const policyId = resolveScriptHash(policy);
    const nameHex = stringToHex(`CONFIG-${variant}`);
    const gate = labScript(lab, variant, "missing_utxo_auth", [policyId, nameHex]);

    // ConfigDatum { paused }, with Aiken's Bool: False = Constr 0, True = Constr 1.
    const configDatum = (isPaused: boolean) =>
      mConStr0([isPaused ? mConStr1([]) : mConStr0([])]);
    const genuineConfig = (isPaused: boolean) =>
      output({
        address: lab.admin.address,
        value: { lovelace: 3n * ADA, [policyId + nameHex]: 1n },
        datum: { type: "inline", data: configDatum(isPaused) },
      });

    const lock = async (txs: string[]) => {
      const tx = await send(lab, lab.user, [
        lockedAt(gate, 10n * ADA, mConStr0([lab.attacker.keyHash])),
      ]);
      txs.push(tx);
      return outputAt(lab, tx, 0);
    };
    const release = (locked: UTxO, configUtxo: UTxO) =>
      send(lab, lab.attacker, [
        spendFrom(gate, locked),
        referenceInput({ utxo: configUtxo }),
        signedBy(lab.attacker),
      ]);

    let configTx = "";
    let pauseTx = "";
    let lockedTx = "";
    let target: UTxO;
    let forged: UTxO;
    const finding = await verify({
      expected: "Nothing is released while the genuine config is paused.",
      control: async (txs) => {
        configTx = await send(lab, lab.admin, [
          mint.native({ script: policy, assets: { [nameHex]: 1n } }),
          genuineConfig(false),
        ]);
        txs.push(configTx);
        return release(await lock(txs), await outputAt(lab, configTx, 0));
      },
      setup: async (txs) => {
        pauseTx = await send(lab, lab.admin, [
          spend.pubKey({ utxo: await outputAt(lab, configTx, 0) }),
          genuineConfig(true),
        ]);
        target = await lock(txs);
        lockedTx = target.input.txHash;
        const forgeTx = await send(lab, lab.attacker, [
          output({
            address: lab.attacker.address,
            value: { lovelace: 3n * ADA },
            datum: { type: "inline", data: configDatum(false) },
          }),
        ]);
        txs.push(pauseTx, forgeTx);
        forged = await outputAt(lab, forgeTx, 0);
      },
      attack: async (txs) => {
        txs.push(await release(target, forged));
      },
      check: async () => {
        const stillPaused = (await unspentAt(lab, lab.admin.address, pauseTx)).length > 0;
        const released = (await unspentAt(lab, gate.address, lockedTx)).length === 0;
        return {
          violated: stillPaused && released,
          observed: `Genuine config still paused: ${stillPaused}. Locked funds released: ${released}.`,
        };
      },
    });
    return { ...finding, scriptHash: gate.hash };
  },
};

const doubleSatisfaction: Scenario = {
  id: "double-satisfaction",
  title: "Double Satisfaction",
  async run(lab, variant) {
    const sale = labScript(lab, variant, "double_satisfaction");
    const price = 5n * ADA;
    const order = lockedAt(sale, 10n * ADA, mConStr0([lab.user.keyHash, price]));
    const paymentFor = (utxo: UTxO) =>
      output({
        address: lab.user.address,
        value: { lovelace: price },
        datum: {
          type: "inline",
          data: mConStr0([utxo.input.txHash, utxo.input.outputIndex]),
        },
      });

    let orders: UTxO[] = [];
    let ordersTx = "";
    let attackTx = "";
    const finding = await verify({
      expected: "Each spent order is paid for separately.",
      control: async (txs) => {
        const tx = await send(lab, lab.user, [order]);
        txs.push(tx);
        const utxo = await outputAt(lab, tx, 0);
        return send(lab, lab.attacker, [spendFrom(sale, utxo), paymentFor(utxo)]);
      },
      setup: async (txs) => {
        ordersTx = await send(lab, lab.user, [order, order]);
        txs.push(ordersTx);
        orders = [await outputAt(lab, ordersTx, 0), await outputAt(lab, ordersTx, 1)];
      },
      attack: async (txs) => {
        attackTx = await send(lab, lab.attacker, [
          ...orders.map((utxo) => spendFrom(sale, utxo)),
          paymentFor(orders[0]!),
        ]);
        txs.push(attackTx);
      },
      check: async () => {
        const open = (await unspentAt(lab, sale.address, ordersTx)).length;
        const paid = totalLovelace(await unspentAt(lab, lab.user.address, attackTx));
        return {
          violated: open === 0 && paid < 2n * price,
          observed: `Orders spent: ${2 - open} of 2. Seller received ${paid} lovelace; two orders cost ${2n * price}.`,
        };
      },
    });
    return { ...finding, scriptHash: sale.hash };
  },
};

const uncheckedInputs: Scenario = {
  id: "unchecked-inputs",
  title: "Unchecked Inputs",
  async run(lab, variant) {
    const vault = labScript(lab, variant, "unchecked_inputs");
    const limit = 1n * ADA;
    const datum = mConStr0([lab.attacker.keyHash, limit]);
    const withdraw = (utxos: UTxO[], remaining: bigint) =>
      send(lab, lab.attacker, [
        ...utxos.map((utxo) => spendFrom(vault, utxo)),
        lockedAt(vault, remaining, datum),
        signedBy(lab.attacker),
      ]);

    const before = 103n * ADA;
    let targets: UTxO[] = [];
    let targetsTx = "";
    let attackTx = "";
    const finding = await verify({
      expected: "One transaction removes at most the limit (1 ADA) from the vault.",
      control: async (txs) => {
        const tx = await send(lab, lab.user, [lockedAt(vault, 10n * ADA, datum)]);
        txs.push(tx);
        return withdraw([await outputAt(lab, tx, 0)], 9n * ADA);
      },
      setup: async (txs) => {
        // The small UTxO is output 0, so the ledger orders it first.
        targetsTx = await send(lab, lab.user, [
          lockedAt(vault, 3n * ADA, datum),
          lockedAt(vault, 100n * ADA, datum),
        ]);
        txs.push(targetsTx);
        targets = [await outputAt(lab, targetsTx, 0), await outputAt(lab, targetsTx, 1)];
      },
      attack: async (txs) => {
        attackTx = await withdraw(targets, 2n * ADA);
        txs.push(attackTx);
      },
      check: async () => {
        const kept =
          totalLovelace(await unspentAt(lab, vault.address, attackTx)) +
          totalLovelace(await unspentAt(lab, vault.address, targetsTx));
        const removed = before - kept;
        return {
          violated: removed > limit,
          observed: `Removed ${removed} lovelace in one transaction; the limit is ${limit}.`,
        };
      },
    });
    return { ...finding, scriptHash: vault.hash };
  },
};

export const SCENARIOS: Scenario[] = [
  datumHijacking,
  missingUtxoAuth,
  doubleSatisfaction,
  uncheckedInputs,
];
