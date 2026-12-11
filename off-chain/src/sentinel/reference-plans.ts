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

