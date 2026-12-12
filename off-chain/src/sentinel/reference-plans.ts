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

// ------------------ Token plans: the vesting also holds a token ----------------
// The position vests 10 ADA and 10 units of token `t`, half of it vested (the
// schedule runs from an hour ago to an hour ahead). The tokens are hypothetical:
// they exist only inside the evaluation. Every attack is expected to be
// Rejected; the lovelace side of each attack is kept valid, so that a rejection
// can only come from the token. Sentinel's checks have no token predicate, so
// an accepted attack would be judged by its lovelace effect.

const TOKEN_ENTRY = "con0(policyId(t), assetName(t), int(10))";
const tokenDatum = (beneficiary: string, locker: string) =>
  `con0(con0(keyHash(${beneficiary})), con0(keyHash(${locker})), list(con0(bytes(), bytes(), int(${ADA10})), ${TOKEN_ENTRY}), time(${-HOUR}), time(${HOUR}), time(${3 * HOUR}))`;
const units = (n: number, token = "t") => Array.from({ length: n }, () => token);
const TOKENS = [
  { label: "t", name: "VEST" },
  { label: "u", name: "FAKE" },
];

const lockWithTokens = (label: string, out: string, datum: string): TxPlanInput => ({
  label, payer: "user", spend: [], referenceInputs: [], mint: [], signers: [],
  outputs: [{ label: out, to: "script", lovelace: ADA10, datum, tokens: units(10) }],
});
/** A claim by `payer` of a half-vested position: what stays at the script, and what is paid out. */
const claimWithTokens = (
  label: string,
  payer: "user" | "attacker",
  spent: string[],
  datum: string,
  stays: { lovelace: number; tokens: string[]; datum?: string },
  paid: { lovelace: number; tokens: string[] },
  extraSpend: string[] = [],
): TxPlanInput => ({
  label,
  payer,
  spend: [...spent.map((utxo) => ({ utxo, redeemer: "con0()" })), ...extraSpend.map((utxo) => ({ utxo }))],
  referenceInputs: ["settings"],
  mint: [],
  signers: [payer],
  validFromNow: true,
  outputs: [
    { to: "script", lovelace: stays.lovelace, datum: stays.datum ?? datum, tokens: stays.tokens },
    { label: `${label}_paid`, to: payer, lovelace: paid.lovelace, tokens: paid.tokens },
  ],
});
const tokenPlan = (p: {
  title: string;
  description: string;
  property: string;
  setup?: TxPlanInput[];
  attack: TxPlanInput[];
  spent: string[];
  netOutOfScript: number;
}): AttackPlan => ({
  title: p.title,
  description: p.description,
  property: p.property,
  params: [],
  tokens: TOKENS,
  // Honest: the beneficiary claims part and leaves a generous remainder.
  control: [
    lockWithTokens("c_lock", "c_pos", tokenDatum("user", "user")),
    claimWithTokens("c_act", "user", ["c_pos"], tokenDatum("user", "user"), { lovelace: 6_000_000, tokens: units(6) }, { lovelace: 3_500_000, tokens: units(4) }),
  ],
  setup: [lockWithTokens("lock", "victim", tokenDatum("attacker", "user")), ...(p.setup ?? [])],
  attack: p.attack,
  check: { spent: p.spent, netOutOfScript: p.netOutOfScript, paidTo: [] },
});
const ATTACKER = tokenDatum("attacker", "user");

VESTING_PREPROD_PLANS.push(
  {
    id: "vesting-token-strip",
    explanation: "A claim leaves the right lovelace at the script but none of the vested token, and pays all of it to the beneficiary.",
    plan: tokenPlan({
      title: "Claim all the tokens, leave the ADA",
      description: "Half is vested. The remainder keeps 6 ADA (enough) and no token; the attacker is paid all 10 tokens.",
      property: "A claim leaves at the script the part of every asset that has not vested, tokens included.",
      attack: [claimWithTokens("attack", "attacker", ["victim"], ATTACKER, { lovelace: 6_000_000, tokens: [] }, { lovelace: 3_500_000, tokens: units(10) })],
      spent: ["victim"],
      netOutOfScript: 3_000_000,
    }),
  },
  {
    id: "vesting-token-swap",
    explanation: "A claim replaces the vested token in the remainder with a worthless one of the same quantity.",
    plan: tokenPlan({
      title: "Swap the vested token for a fake one",
      description: "The remainder keeps 6 ADA and 5 units of a different token; the attacker takes all 10 real tokens.",
      property: "The remainder of a claim holds the vested token itself, not another asset.",
      setup: [
        {
          label: "fund_fake", payer: "attacker", spend: [], referenceInputs: [], mint: [], signers: [],
          outputs: [{ label: "fake", to: "attacker", lovelace: 3_000_000, tokens: units(5, "u") }],
        },
      ],
      attack: [claimWithTokens("attack", "attacker", ["victim"], ATTACKER, { lovelace: 6_000_000, tokens: units(5, "u") }, { lovelace: 3_500_000, tokens: units(10) }, ["fake"])],
      spent: ["victim"],
      netOutOfScript: 3_000_000,
    }),
  },
  {
    id: "vesting-token-two-positions",
    explanation: "One remainder, holding tokens for one position, is used for two positions spent together.",
    plan: tokenPlan({
      title: "Two token positions, one remainder",
      description: "Two half-vested positions are claimed in one transaction with a single remainder, so the tokens of the second are taken.",
      property: "Each spent position keeps its own remainder, with its own tokens.",
      setup: [lockWithTokens("lock_b", "victim_b", ATTACKER)],
      attack: [claimWithTokens("attack", "attacker", ["victim", "victim_b"], ATTACKER, { lovelace: 6_000_000, tokens: units(6) }, { lovelace: 13_500_000, tokens: units(14) })],
      spent: ["victim", "victim_b"],
      netOutOfScript: 13_000_000,
    }),
  },
  {
    id: "vesting-token-rewrite-total",
    explanation: "A claim rewrites the datum so that the token's total is 1, then keeps a remainder that matches it.",
    plan: tokenPlan({
      title: "Lower the token total in the datum",
      description: "The remainder carries a datum where the token total is 1 instead of 10, and holds 6 ADA and 6 tokens.",
      property: "A claim never changes the datum of what stays locked, including the token amounts.",
      attack: [
        claimWithTokens(
          "attack", "attacker", ["victim"], ATTACKER,
          { lovelace: 6_000_000, tokens: units(6), datum: ATTACKER.replace(TOKEN_ENTRY, "con0(policyId(t), assetName(t), int(1))") },
          { lovelace: 3_500_000, tokens: units(4) },
        ),
      ],
      spent: ["victim"],
      netOutOfScript: 3_000_000,
    }),
  },
);
