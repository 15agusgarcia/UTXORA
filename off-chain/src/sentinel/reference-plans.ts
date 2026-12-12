// Hand-written attack plans for known lab cases. They check the executor on a
// devnet (a plan known to work must be Confirmed on the vulnerable validator
// and Rejected by the fixed one) and show the Attack Generator's format.

import type { AttackPlan } from "./attack-plan.js";

/** The lab's datum hijacking (vulnerable and fixed datum_hijacking.ak). */
export const DATUM_HIJACKING_PLAN: AttackPlan = {
  title: "Rewrite the vault owner on a deposit, then withdraw",
  description: "Deposit keeps the lovelace but writes the attacker as owner; the attacker then withdraws.",
  property: "A deposit cannot change the owner of the vault.",
  params: [],
  tokens: [],
  control: [
    { label: "c_lock", payer: "user", spend: [], referenceInputs: [], mint: [], signers: [],
      outputs: [{ label: "c_vault", to: "script", lovelace: 10_000_000, datum: "con0(keyHash(user))", tokens: [] }] },
    { label: "c_withdraw", payer: "user", spend: [{ utxo: "c_vault", redeemer: "con1()" }], referenceInputs: [], mint: [],
      signers: ["user"], outputs: [] },
  ],
  setup: [
    { label: "lock", payer: "user", spend: [], referenceInputs: [], mint: [], signers: [],
      outputs: [{ label: "vault", to: "script", lovelace: 10_000_000, datum: "con0(keyHash(user))", tokens: [] }] },
  ],
  attack: [
    { label: "hijack", payer: "attacker", spend: [{ utxo: "vault", redeemer: "con0()" }], referenceInputs: [], mint: [], signers: [],
      outputs: [{ label: "hijacked", to: "script", lovelace: 10_000_000, datum: "con0(keyHash(attacker))", tokens: [] }] },
    { label: "steal", payer: "attacker", spend: [{ utxo: "hijacked", redeemer: "con1()" }], referenceInputs: [], mint: [],
      signers: ["attacker"], outputs: [] },
  ],
  check: { spent: ["vault", "hijacked"], netOutOfScript: 10_000_000, paidTo: [] },
};


// ---------------------- The deployed vesting on Preprod -----------------------
// Hand-written plans for rules the Researcher did not propose (it found nothing
// in vesting.ak) and the Preprod audit does not cover: who may claim or cancel,
// and when. Every attack is expected to be Rejected. They run with
// `attack --preprod <payer> --reference` against the deployed script.
// "user" is the honest party; "attacker" is the key that builds the transaction.

const ADA10 = 10_000_000;
/** A VestingDatum of 10 ADA; the three times are offsets (ms) from the chain's now. */
const vestingDatum = (beneficiary: string, locker: string, start: number, end: number, recovery: number) =>
  `con0(con0(keyHash(${beneficiary})), con0(keyHash(${locker})), list(con0(bytes(), bytes(), int(${ADA10}))), time(${start}), time(${end}), time(${recovery}))`;
const HOUR = 3_600_000;
/** Fully vested and past its recovery time: either party may act. */
const MATURE = vestingDatum("user", "user", -4 * HOUR, -3 * HOUR, -2 * HOUR);

type TxPlanInput = AttackPlan["control"][number];
const lock = (label: string, out: string, datum: string): TxPlanInput => ({
  label, payer: "user", spend: [], referenceInputs: [], mint: [], signers: [],
  outputs: [{ label: out, to: "script", lovelace: ADA10, datum, tokens: [] }],
});
const act = (label: string, payer: "user" | "attacker", utxo: string, redeemer: "con0()" | "con1()", out: string): TxPlanInput => ({
  label, payer, spend: [{ utxo, redeemer }], referenceInputs: ["settings"], mint: [], signers: [payer], validFromNow: true,
  outputs: [{ label: out, to: payer, lovelace: 9_500_000, tokens: [] }],
});
const vestingPlan = (p: { title: string; description: string; property: string; control: "claim" | "cancel"; datum: string; redeemer: "con0()" | "con1()" }): AttackPlan => ({
  title: p.title,
  description: p.description,
  property: p.property,
  params: [],
  tokens: [],
  control: [
    lock("c_lock", "c_pos", MATURE),
    act("c_act", "user", "c_pos", p.control === "claim" ? "con0()" : "con1()", "c_paid"),
  ],
  setup: [lock("lock", "victim", p.datum)],
  attack: [act("attack", "attacker", "victim", p.redeemer, "loot")],
  check: { spent: ["victim"], netOutOfScript: 9_000_000, paidTo: [] },
});

export const VESTING_PREPROD_PLANS: { id: string; explanation: string; plan: AttackPlan }[] = [
  {
    id: "vesting-cancel-early",
    explanation: "A locker cancels before the recovery time and takes funds the beneficiary is still owed.",
    plan: vestingPlan({
      title: "Cancel before the recovery time",
      description: "The locker (the attacker's key) cancels a position whose recovery time is an hour away.",
      property: "A cancel is accepted only after the position's recovery time.",
      control: "cancel",
      datum: vestingDatum("user", "attacker", -HOUR, HOUR, HOUR),
      redeemer: "con1()",
    }),
  },
  {
    id: "vesting-cancel-by-stranger",
    explanation: "Someone who is not the locker cancels a position after its recovery time.",
    plan: vestingPlan({
      title: "Cancel a position that is not yours",
      description: "The attacker signs a cancel of a mature position whose locker is the user.",
      property: "Only the locker can cancel a position.",
      control: "cancel",
      datum: MATURE,
      redeemer: "con1()",
    }),
  },
  {
    id: "vesting-claim-by-stranger",
    explanation: "Someone who is not the beneficiary claims a fully vested position.",
    plan: vestingPlan({
      title: "Claim a position that is not yours",
      description: "The attacker signs a claim of a fully vested position whose beneficiary is the user.",
      property: "Only the beneficiary can claim a position.",
      control: "claim",
      datum: MATURE,
      redeemer: "con0()",
    }),
  },
  {
    id: "vesting-claim-before-start",
    explanation: "The beneficiary claims everything before the schedule has started.",
    plan: vestingPlan({
      title: "Claim before the schedule starts",
      description: "The attacker is the beneficiary of a position whose schedule starts in an hour, and claims all of it now.",
      property: "Nothing can be claimed before the schedule starts.",
      control: "claim",
      datum: vestingDatum("attacker", "user", HOUR, 2 * HOUR, 3 * HOUR),
      redeemer: "con0()",
    }),
  },
];
