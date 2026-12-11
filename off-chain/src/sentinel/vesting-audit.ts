// Sentinel against the real protocol: the pausable vesting. Every attack is
// expected to be Rejected; a Confirmed one is a bug in UTXORA.

import { requiredRemainder } from "@contracts-library/meshjs";
import {
  guard,
  mConStr0,
  mConStr1,
  output,
  referenceInput,
  type UTxO,
  validity,
} from "@meshsdk/core";

import { findSettingsUtxo, type SettingsRef } from "../contract.js";
import { waitForTx } from "../node.js";
import { chainTime, launchSettings, ProtocolSettings, protocolSettingsData } from "../settings.js";
import {
  cancelParts,
  claimParts,
  lockParts,
  pausableVestingScript,
  spendPosition,
  type VestingDatum,
  vestingOutput,
  type VestingScript,
} from "../vesting.js";
import { builderFor, type Lab, outputAt, send, unspentAt, verify } from "./lab.js";
import type { ScenarioResult } from "./scenarios.js";

const ADA = 1_000_000n;

type Instance = { ref: SettingsRef; utxo: UTxO; script: VestingScript };

/** A Settings instance of its own, born paused or not, and its vesting script. */
async function deploy(lab: Lab, paused: boolean): Promise<Instance> {
  const input = { provider: lab.provider, wallet: lab.admin.wallet, network: lab.network };
  const launch = await launchSettings({ ...input, applyDelay: 0, paused });
  await launch.built.sign();
  await launch.built.submit();
  await waitForTx(lab.provider, launch.built.txHash);
  const { ref } = new ProtocolSettings({ ...input, deployment: launch.deployment });
  const utxo = await findSettingsUtxo(lab.provider, ref);
  if (!utxo) throw new Error("the Settings UTxO did not appear");
  return { ref, utxo, script: pausableVestingScript(builderFor(lab), ref) };
}

/** The user locks `ada` for the attacker, halfway through the schedule or expired. */
async function schedule(lab: Lab, ada: bigint, expired = false): Promise<VestingDatum> {
  const now = await chainTime(lab.provider);
  return {
    beneficiary: { kind: "key", hash: lab.attacker.keyHash },
    locker: { kind: "key", hash: lab.user.keyHash },
    vesting: [{ policyId: "", assetName: "", total: ada * ADA }],
    ...(expired
      ? { startTime: now - 90_000, endTime: now - 60_000, recoveryTime: now - 30_000 }
      : { startTime: now - 600_000, endTime: now + 1_800_000, recoveryTime: now + 3_600_000 }),
  };
}

type Position = { utxo: UTxO; datum: VestingDatum };

async function lock(
  lab: Lab,
  at: Instance,
  datums: VestingDatum[],
  txs: string[],
): Promise<Position[]> {
  const tx = await send(
    lab,
    lab.user,
    datums.flatMap((datum) => lockParts(at.script, datum)),
  );
  txs.push(tx);
  return Promise.all(
    datums.map(async (datum, i) => ({ utxo: await outputAt(lab, tx, i), datum })),
  );
}

async function claim(lab: Lab, at: Instance, position: Position): Promise<string> {
  return send(
    lab,
    lab.attacker,
    claimParts({
      script: at.script,
      ...position,
      validFrom: await chainTime(lab.provider),
      settingsUtxo: at.utxo,
    }),
  );
}

type Attack = {
  id: string;
  title: string;
  expected: string;
  /** Which instance the attacked positions live in. */
  target: "live" | "paused";
  /** The schedules to lock. */
  positions: (lab: Lab) => Promise<VestingDatum[]>;
  attack: (lab: Lab, at: Instance, positions: Position[]) => Promise<string>;
  /** The honest transaction on the live instance; a claim unless given. */
  control?: (lab: Lab, live: Instance, txs: string[]) => Promise<string>;
};

async function cancel(lab: Lab, at: Instance, position: Position): Promise<string> {
  return send(
    lab,
    lab.user,
    cancelParts({
      script: at.script,
      ...position,
      validFrom: await chainTime(lab.provider),
      settingsUtxo: at.utxo,
    }),
  );
}

const honestClaim = async (lab: Lab, live: Instance, txs: string[]) => {
  const [position] = await lock(lab, live, [await schedule(lab, 100n)], txs);
  return claim(lab, live, position!);
};

/** Claim with a hand-made continuation: what an attacker would write. */
async function craftedClaim(
  lab: Lab,
  at: Instance,
  spent: Position[],
  continuations: ReturnType<typeof vestingOutput>[],
  settingsUtxo: UTxO,
  validFrom: number,
): Promise<string> {
  return send(lab, lab.attacker, [
    ...spent.map((p) => spendPosition(at.script, p.utxo, "claim")),
    ...continuations,
    guard.pubKey({ keyHash: lab.attacker.keyHash }),
    validity({ from: validFrom }),
    referenceInput({ utxo: settingsUtxo }),
  ]);
}

const remainderOf = (script: VestingScript, datum: VestingDatum, now: number) =>
  vestingOutput(script, datum, requiredRemainder(datum, now));

const ATTACKS: Attack[] = [
  {
    id: "vesting-datum-hijacking",
    title: "Datum Hijacking: shorten the schedule on a claim",
    expected: "A claim never changes the datum of what stays locked.",
    target: "live",
    positions: async (lab) => [await schedule(lab, 100n)],
    attack: async (lab, at, [p]) => {
      const now = await chainTime(lab.provider);
      const rewritten = { ...p!.datum, endTime: now + 1_000 };
      const output = vestingOutput(at.script, rewritten, requiredRemainder(p!.datum, now));
      return craftedClaim(lab, at, [p!], [output], at.utxo, now);
    },
  },
  {
    id: "vesting-forged-settings",
    title: "Missing UTxO Authentication: bypass the pause with a forged Settings",
    expected: "A Settings UTxO without the NFT is never accepted.",
    target: "paused",
    positions: async (lab) => [await schedule(lab, 100n)],
    attack: async (lab, at, [p]) => {
      const forgeTx = await send(lab, lab.attacker, [
        output({
          address: lab.attacker.address,
          value: { lovelace: 3n * ADA },
          datum: {
            type: "inline",
            data: mConStr0([protocolSettingsData(false), mConStr1([]), mConStr1([])]),
          },
        }),
      ]);
      const forged = await outputAt(lab, forgeTx, 0);
      const now = await chainTime(lab.provider);
      return craftedClaim(lab, at, [p!], [remainderOf(at.script, p!.datum, now)], forged, now);
    },
  },
  {
    id: "vesting-double-satisfaction",
    title: "Double Satisfaction: one remainder for two positions",
    expected: "Each spent position keeps its own remainder.",
    target: "live",
    positions: async (lab) => {
      const datum = await schedule(lab, 100n);
      return [datum, datum];
    },
    attack: async (lab, at, positions) => {
      const now = await chainTime(lab.provider);
      const only = remainderOf(at.script, positions[0]!.datum, now);
      return craftedClaim(lab, at, positions, [only], at.utxo, now);
    },
  },
  {
    id: "vesting-unchecked-inputs",
    title: "Unchecked Inputs: drain a second position behind a small one",
    expected: "A claim never removes more than what has vested.",
    target: "live",
    positions: async (lab) => [await schedule(lab, 10n), await schedule(lab, 100n)],
    attack: async (lab, at, positions) => {
      const now = await chainTime(lab.provider);
      const small = remainderOf(at.script, positions[0]!.datum, now);
      return craftedClaim(lab, at, positions, [small], at.utxo, now);
    },
  },
  {
    id: "vesting-claim-while-paused",
    title: "Claim while paused",
    expected: "Nothing is claimed while the protocol is paused.",
    target: "paused",
    positions: async (lab) => [await schedule(lab, 100n)],
    attack: async (lab, at, [p]) => claim(lab, at, p!),
  },
  {
    id: "vesting-cancel-while-paused",
    title: "Cancel while paused",
    expected: "The locker cannot cancel while the protocol is paused.",
    target: "paused",
    positions: async (lab) => [await schedule(lab, 100n, true)],
    attack: async (lab, at, [p]) => cancel(lab, at, p!),
    control: async (lab, live, txs) => {
      const [position] = await lock(lab, live, [await schedule(lab, 100n, true)], txs);
      return cancel(lab, live, position!);
    },
  },
];

export type VestingResult = ScenarioResult & { id: string; title: string };

export async function auditVesting(lab: Lab): Promise<VestingResult[]> {
  const live = await deploy(lab, false);
  const paused = await deploy(lab, true);
  const results: VestingResult[] = [];
  for (const attack of ATTACKS) {
    const at = attack.target === "live" ? live : paused;
    let positions: Position[] = [];
    const finding = await verify({
      expected: attack.expected,
      // The honest transaction on the live instance proves the path works.
      control: (txs) => (attack.control ?? honestClaim)(lab, live, txs),
      setup: async (txs) => {
        positions = await lock(lab, at, await attack.positions(lab), txs);
      },
      attack: async (txs) => {
        txs.push(await attack.attack(lab, at, positions));
      },
      check: async () => {
        const open = (await unspentAt(lab, at.script.address, positions[0]!.utxo.input.txHash))
          .length;
        return {
          violated: open < positions.length,
          observed: `The attack was accepted: ${positions.length - open} position(s) spent.`,
        };
      },
    });
    results.push({ id: attack.id, title: attack.title, ...finding, scriptHash: at.script.hash });
  }
  return results;
}
