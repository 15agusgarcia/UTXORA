// The attack library: what Sentinel knows about each lab case, as the stages
// before and after execution would produce it (hypothesis, scenario, impact,
// severity, remediation). Written by hand today; the agents will emit the same
// structures (./model.ts). Execution evidence is NOT here: it comes from a run.
//
// Code is located by anchors, not line numbers, so an edit to a validator
// cannot leave a stale location: report.ts resolves each anchor to exactly one
// line, and fails if it is missing or ambiguous (see catalog.test.ts).

import type { AttackScenario, Category, Hypothesis, Impact, Remediation, Severity } from "./model.js";

/** A span found by a unique substring of its first (or `before`-offset) line. */
export type Anchor = {
  /** Repo-relative path of an Aiken source file. */
  file: string;
  /** Text that appears on exactly one line of the file. */
  text: string;
  /** Lines to include before the anchor line. */
  before?: number;
  /** Lines to include after the anchor line. */
  after: number;
};

export type CatalogEntry = {
  /** The scenario id used by scenarios.ts and the run's results. */
  id: string;
  title: string;
  category: Category;
  vulnerable: { validator: string; flaw: Anchor };
  fixed: { validator: string; fix: Anchor };
  hypothesis: Omit<Hypothesis, "id" | "category" | "validator" | "location">;
  scenario: Omit<AttackScenario, "id" | "hypothesisId" | "category" | "title">;
  severity: Severity;
  impact: Impact;
  remediation: Omit<Remediation, "fixedValidator" | "fixedLocation">;
};

const lab = (variant: "vulnerable" | "fixed", name: string) =>
  `on-chain/validators/${variant}/${name}.ak`;

export const CATALOG: CatalogEntry[] = [
  {
    id: "datum-hijacking",
    title: "Datum Hijacking in the savings vault",
    category: "datum-hijacking",
    vulnerable: {
      validator: "vulnerable/datum_hijacking",
      flaw: { file: lab("vulnerable", "datum_hijacking"), text: "FLAW: the continuing datum", after: 8 },
    },
    fixed: {
      validator: "fixed/datum_hijacking",
      fix: { file: lab("fixed", "datum_hijacking"), text: "let vault_inputs", after: 15 },
    },
    hypothesis: {
      explanation:
        "`Deposit` only checks that some output at the vault address holds at least as much " +
        "lovelace as the spent vault. It never compares that output's datum with the vault's, " +
        "so whoever deposits can write a new `owner`.",
      conditions: [
        "A vault UTxO exists at the script address.",
        "Anyone may spend it with the `Deposit` redeemer (no signature required).",
      ],
    },
    scenario: {
      description:
        "The attacker 'deposits' into the user's vault, re-locking the same value under a datum " +
        "that names the attacker as owner, then withdraws it as the new owner.",
      property: "Only the original owner can ever withdraw; a deposit never changes the datum.",
      scriptInputs: 1,
      inputs: ["The user's vault: 10 ADA, datum `{ owner: user }`."],
      outputs: [
        "Transaction 1: 10 ADA back at the vault, datum `{ owner: attacker }`.",
        "Transaction 2: the 10 ADA to the attacker's wallet.",
      ],
      datum: "`VaultDatum { owner }`, rewritten from the user's key hash to the attacker's.",
      redeemer: "Transaction 1: `Deposit` (Constr 0). Transaction 2: `Withdraw` (Constr 1).",
      transactions: [
        "Spend the vault with `Deposit`; output 10 ADA to the vault with `{ owner: attacker }`. No signature.",
        "Spend the new vault UTxO with `Withdraw`, signed by the attacker.",
      ],
    },
    severity: {
      level: "critical",
      justification:
        "Any third party can take the whole balance of any vault, with no precondition beyond " +
        "building a transaction.",
    },
    impact: {
      property: "Only the original owner can ever withdraw.",
      assetsAtRisk: "Every asset held by every vault.",
      consequences: "Total loss of deposited funds; ownership of each vault can be taken over.",
    },
    remediation: {
      cause: "The continuing output is matched by address and lovelace only; its datum is free.",
      changes: [
        "Require the continuing output to carry the same datum as the spent vault.",
        "Require it to keep every non-ADA asset and to hold at least as much lovelace.",
        "Reject a reference script on the continuing output.",
        "Allow a single vault input per transaction, so one output cannot continue two vaults.",
      ],
      recommendation:
        "Treat the datum as state: a transition that should not change it must check it is " +
        "carried over unchanged.",
    },
  },
  {
    id: "missing-utxo-auth",
    title: "Missing UTxO Authentication in the pausable release",
    category: "missing-utxo-auth",
    vulnerable: {
      validator: "vulnerable/missing_utxo_auth",
      flaw: { file: lab("vulnerable", "missing_utxo_auth"), text: "FLAW: whoever builds", after: 4 },
    },
    fixed: {
      validator: "fixed/missing_utxo_auth",
      fix: {
        file: lab("fixed", "missing_utxo_auth"),
        text: "quantity_of(input.output.value, config_policy, config_name) == 1",
        before: 4,
        after: 10,
      },
    },
    hypothesis: {
      explanation:
        "The validator reads `paused` from the first reference input, whatever it is. It is " +
        "parameterised by the config NFT but never checks that the reference input holds it, " +
        "so the transaction builder picks which config is trusted.",
      conditions: [
        "The genuine config says `paused = True`.",
        "The attacker can create any UTxO with a config-shaped inline datum.",
        "The attacker is the beneficiary of a locked UTxO (the signature check still applies).",
      ],
    },
    scenario: {
      description:
        "While the administrator has paused the protocol, the beneficiary creates a fake config " +
        "saying `paused = False` and references it instead of the genuine one.",
      property: "Nothing is released while the genuine config is paused.",
      scriptInputs: 1,
      inputs: [
        "The locked UTxO: 10 ADA, datum `{ beneficiary: attacker }`.",
        "Reference input: a UTxO at the attacker's address, 3 ADA, datum `{ paused: False }`, no NFT.",
      ],
      outputs: ["The 10 ADA to the attacker's wallet."],
      datum: "`ConfigDatum { paused: False }` on the forged reference input.",
      redeemer: "Any (unused by the validator).",
      transactions: [
        "Create the forged config UTxO at the attacker's own address.",
        "Spend the locked UTxO, referencing the forged config, signed by the attacker.",
      ],
    },
    severity: {
      level: "medium",
      justification:
        "It defeats the emergency stop, the control meant to contain an incident. The funds still " +
        "go to their rightful beneficiary, so no one is paid what they are not owed.",
    },
    impact: {
      property: "Nothing is released while the genuine config is paused.",
      assetsAtRisk: "Every locked UTxO, during a pause.",
      consequences:
        "A pause no longer protects anything: if it was triggered because a beneficiary key " +
        "leaked, the holder of that key can still drain the funds.",
    },
    remediation: {
      cause: "The reference input is trusted by its datum's shape, not by its identity.",
      changes: [
        "Find the reference input that holds exactly one config NFT (`config_policy`, `config_name`).",
        "Fail if no reference input holds it.",
      ],
      recommendation:
        "Authenticate every state UTxO by a token the protocol controls, and mint that token " +
        "once (a one-shot policy), held where only the administrator can change the datum.",
    },
  },
  {
    id: "double-satisfaction",
    title: "Double Satisfaction in the sale order",
    category: "double-satisfaction",
    vulnerable: {
      validator: "vulnerable/double_satisfaction",
      flaw: { file: lab("vulnerable", "double_satisfaction"), text: "FLAW: nothing ties", after: 8 },
    },
    fixed: {
      validator: "fixed/double_satisfaction",
      fix: { file: lab("fixed", "double_satisfaction"), text: "let own_tag", after: 7 },
    },
    hypothesis: {
      explanation:
        "Each order checks that some output pays the seller at least `price`. Nothing ties that " +
        "payment to the order being spent, so one output satisfies every order of the same seller " +
        "in the same transaction.",
      conditions: [
        "Two or more orders from the same seller, with a price the attacker can pay once.",
        "Orders are spent with any redeemer, by anyone.",
      ],
    },
    scenario: {
      description: "The attacker buys two orders in one transaction and pays the seller once.",
      property: "Each spent order is paid for separately.",
      scriptInputs: 2,
      inputs: [
        "Order 1: 10 ADA, datum `{ seller: user, price: 5 ADA }`.",
        "Order 2: 10 ADA, datum `{ seller: user, price: 5 ADA }`.",
      ],
      outputs: ["A single 5 ADA payment to the seller (tagged with order 1's reference)."],
      datum: "`OrderDatum { seller, price }`, unchanged.",
      redeemer: "Any (unused by the validator).",
      transactions: ["Spend both orders; one 5 ADA output to the seller; the rest goes to the attacker."],
    },
    severity: {
      level: "critical",
      justification:
        "Any buyer takes N orders for the price of one; the seller loses (N - 1) × price per " +
        "transaction, with no precondition beyond public access.",
    },
    impact: {
      property: "Each spent order is paid for separately.",
      assetsAtRisk: "Every open order of a seller with more than one order.",
      consequences: "Sellers are paid a fraction of what they sold; their order books can be drained.",
    },
    remediation: {
      cause: "The payment check is shared: every input reads the same outputs, and none claims one.",
      changes: [
        "Require the payment output to carry, as inline datum, the reference of the order it pays.",
      ],
      recommendation:
        "Give every obligation its own, identifiable satisfaction. A tag protects this validator, " +
        "but a different protocol that does not check tags can still count the same output; that " +
        "case is the starting point for Attack Composition.",
    },
  },
  {
    id: "unchecked-inputs",
    title: "Unchecked Inputs in the allowance vault",
    category: "unchecked-inputs",
    vulnerable: {
      validator: "vulnerable/unchecked_inputs",
      flaw: { file: lab("vulnerable", "unchecked_inputs"), text: "FLAW: this is the first", after: 12 },
    },
    fixed: {
      validator: "fixed/unchecked_inputs",
      fix: { file: lab("fixed", "unchecked_inputs"), text: "let vault_inputs", after: 18 },
    },
    hypothesis: {
      explanation:
        "The withdrawal limit is checked against the first input at the vault address, not the " +
        "input being spent, and nothing restricts other vault inputs. Every spent vault approves " +
        "the transaction by looking at the same, smallest one.",
      conditions: [
        "Two vault UTxOs with the same spender, one small and one large.",
        "The small one sorts first among the transaction's inputs.",
        "The attacker is the spender (the signature check still applies).",
      ],
    },
    scenario: {
      description:
        "The spender spends a small vault and a large one together; every check reads the small " +
        "one, so the large one is drained.",
      property: "One transaction removes at most `limit` from the vault address.",
      scriptInputs: 2,
      inputs: [
        "Vault A: 3 ADA, datum `{ spender: attacker, limit: 1 ADA }` (sorts first).",
        "Vault B: 100 ADA, same datum.",
      ],
      outputs: ["2 ADA back at the vault with the same datum; 101 ADA to the attacker."],
      datum: "`AllowanceDatum { spender, limit }`, unchanged.",
      redeemer: "Any (unused by the validator).",
      transactions: ["Spend both vaults; one 2 ADA continuation; signed by the spender."],
    },
    severity: {
      level: "high",
      justification:
        "An authorised spender removes far more than the limit (101 ADA against 1 ADA here). It " +
        "needs the spender's key, so outsiders cannot exploit it alone.",
    },
    impact: {
      property: "One transaction removes at most `limit` from the vault address.",
      assetsAtRisk: "Every vault UTxO of the same spender.",
      consequences: "The allowance is meaningless: a spender empties all their vaults at once.",
    },
    remediation: {
      cause: "The rule is evaluated on a different input than the one being validated.",
      changes: [
        "Check the input being spent (`own_ref`), not the first one at the address.",
        "Allow a single vault input per transaction.",
        "Keep every non-ADA asset and reject a reference script on the continuation.",
      ],
      recommendation:
        "Always validate the input identified by `own_ref`, and state explicitly how many inputs " +
        "of the same script a transaction may spend.",
    },
  },
];

/** Category of the production-protocol audit attacks, by id (no catalog entry). */
export const AUDIT_CATEGORIES: Record<string, Category | undefined> = {
  "vesting-datum-hijacking": "datum-hijacking",
  "vesting-forged-settings": "missing-utxo-auth",
  "vesting-double-satisfaction": "double-satisfaction",
  "vesting-unchecked-inputs": "unchecked-inputs",
};
