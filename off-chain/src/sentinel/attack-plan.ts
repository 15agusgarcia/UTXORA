// The attack plan: how the Attack Generator (Agent 2) writes an attack so the
// Transaction Builder (Agent 3, deterministic, ./executor.ts) can run it. A
// plan is data, never code: transactions by label, Plutus data in a small
// expression language, and a check made of fixed predicates. The plan is
// validated before anything is built (`validatePlan`), so a model cannot make
// the executor do anything outside these rules.

import { mConStr, type Data } from "@meshsdk/core";
import { z } from "zod";

export const ACTORS = ["user", "attacker", "admin"] as const;
export type ActorName = (typeof ACTORS)[number];

const label = z.string().regex(/^[a-z][a-z0-9_]*$/, "lowercase letters, digits and _");
/** A Plutus data expression, see `parseData`. */
const dataExpr = z.string().min(1);

const TxPlan = z.object({
  label,
  payer: z.enum(ACTORS).describe("Builds, pays the fee and signs. Attack transactions: attacker."),
  spend: z.array(z.object({ utxo: label, redeemer: dataExpr.optional() })).describe(
    "UTxOs to spend, by output label. A script UTxO needs a redeemer; a wallet UTxO must be the payer's.",
  ),
  referenceInputs: z.array(label),
  mint: z.array(label).describe("Tokens (from `tokens`) minted by this transaction, one unit each. Payer must be admin."),
  outputs: z.array(
    z.object({
      label: label.optional(),
      to: z.enum(["script", ...ACTORS]),
      lovelace: z.number().int().min(2_000_000),
      datum: dataExpr.optional(),
      tokens: z.array(label).describe("One unit of each listed token; list a token n times to hold n units."),
    }),
  ),
  signers: z.array(z.enum(ACTORS)).describe("Required signers; only the payer can sign."),
  validFromNow: z
    .boolean()
    .optional()
    .describe("The transaction is valid from the chain's current time (needed when the validator reads the validity range)."),
});
export type TxPlan = z.infer<typeof TxPlan>;

export const AttackPlan = z.object({
  title: z.string(),
  description: z.string().describe("The attack in two to four sentences."),
  property: z.string().describe("The security property the attack tries to break."),
  params: z.array(dataExpr).describe("The validator's parameters, in order; [] if it takes none."),
  tokens: z.array(z.object({ label, name: z.string().regex(/^[A-Za-z0-9-]{1,24}$/) })).describe(
    "Tokens of a one-signature policy held by admin; mint each once, in a control or setup transaction.",
  ),
  control: z.array(TxPlan).min(1).describe("The honest use of the same feature; must be accepted."),
  setup: z.array(TxPlan).describe("Creates the UTxOs the attack needs (victim locks, forged UTxOs)."),
  attack: z.array(TxPlan).min(1),
  check: z.object({
    spent: z.array(label).describe("Output labels that must be spent after the attack."),
    netOutOfScript: z.number().int().optional().describe(
      "Minimum lovelace the attack transactions take out of the script: script inputs spent minus outputs to the script.",
    ),
    paidTo: z
      .array(z.object({ actor: z.enum(ACTORS), lessThan: z.number().int() }))
      .describe("The attack transactions pay this actor less than this, in total."),
  }),
});
export type AttackPlan = z.infer<typeof AttackPlan>;

/** The units an output's `tokens` list stands for: each listing is one unit. */
export function tokenUnits(tokens: string[], unitOf: (token: string) => string): Record<string, bigint> {
  const units: Record<string, bigint> = {};
  for (const t of tokens) units[unitOf(t)] = (units[unitOf(t)] ?? 0n) + 1n;
  return units;
}

// ------------------------------- Plutus data ---------------------------------

/** Values the executor knows only at run time. */
export type DataContext = {
  keyHash(actor: ActorName): string;
  txHash(output: string): string;
  outputIndex(output: string): number;
  policyId(token: string): string;
  assetName(token: string): string;
  /** The chain's current time in POSIX ms, plus `offsetMs`. */
  time(offsetMs: number): number;
};

/** Labels and actors an expression refers to, for validation before a run. */
export type DataRefs = { actors: string[]; outputs: string[]; tokens: string[] };

type Node =
  | { kind: "con"; n: number; fields: Node[] }
  | { kind: "list"; items: Node[] }
  | { kind: "int"; value: bigint }
  | { kind: "bytes"; hex: string }
  | { kind: "ref"; fn: string; arg: string };

const REF_FNS = ["keyHash", "txHash", "outputIndex", "outRef", "policyId", "assetName", "time"] as const;

/**
 * Plutus data, written as:
 *   con<N>(e, ...)  constructor N      list(e, ...)   int(-5)   bytes(ab01)
 *   true / false    Aiken Bool (con1 / con0)   none / some(e)  Aiken Option
 *   keyHash(user)   txHash(o)   outputIndex(o)   outRef(o) = con0(txHash, index)
 *   policyId(t)     assetName(t)
 *   time(-600000)   the chain's current time (POSIX ms) plus an offset, as an int
 */
export function parseExpr(text: string): Node {
  let i = 0;
  const ws = () => {
    while (i < text.length && /\s/.test(text[i]!)) i++;
  };
  const word = () => {
    ws();
    const m = /^[A-Za-z_][A-Za-z0-9_]*|^-?[0-9]+|^[0-9a-fA-F]+/.exec(text.slice(i));
    if (!m) throw new Error(`expected a name at ${i} in "${text}"`);
    i += m[0].length;
    return m[0];
  };
  const args = (): Node[] => {
    ws();
    if (text[i] !== "(") throw new Error(`expected "(" at ${i} in "${text}"`);
    i++;
    const out: Node[] = [];
    ws();
    if (text[i] === ")") {
      i++;
      return out;
    }
    for (;;) {
      out.push(node());
      ws();
      if (text[i] === ",") {
        i++;
        continue;
      }
      if (text[i] === ")") {
        i++;
        return out;
      }
      throw new Error(`expected "," or ")" at ${i} in "${text}"`);
    }
  };
  const rawArg = () => {
    ws();
    if (text[i] !== "(") throw new Error(`expected "(" at ${i} in "${text}"`);
    i++;
    const close = text.indexOf(")", i);
    if (close < 0) throw new Error(`missing ")" in "${text}"`);
    const arg = text.slice(i, close).trim();
    i = close + 1;
    return arg;
  };
  const node = (): Node => {
    const name = word();
    if (name === "true") return { kind: "con", n: 1, fields: [] };
    if (name === "false" || name === "none") return { kind: "con", n: name === "none" ? 1 : 0, fields: [] };
    if (name === "some") return { kind: "con", n: 0, fields: args() };
    const con = /^con([0-9]+)$/.exec(name);
    if (con) return { kind: "con", n: Number(con[1]), fields: args() };
    if (name === "list") return { kind: "list", items: args() };
    if (name === "int") {
      const v = rawArg();
      if (!/^-?[0-9]+$/.test(v)) throw new Error(`int(${v}) is not an integer`);
      return { kind: "int", value: BigInt(v) };
    }
    if (name === "bytes") {
      const v = rawArg();
      if (!/^([0-9a-fA-F]{2})*$/.test(v)) throw new Error(`bytes(${v}) is not hex`);
      return { kind: "bytes", hex: v.toLowerCase() };
    }
    if ((REF_FNS as readonly string[]).includes(name)) return { kind: "ref", fn: name, arg: rawArg() };
    if (/^[0-9a-fA-F]+$/.test(name)) {
      throw new Error(`bare value "${name}" in "${text}": write int(...) or bytes(...) for a literal, policyId(t) / assetName(t) for a token, keyHash(actor) for a key`);
    }
    throw new Error(`unknown "${name}" in "${text}"`);
  };
  const result = node();
  ws();
  if (i !== text.length) throw new Error(`unexpected "${text.slice(i)}" in "${text}"`);
  return result;
}

export function refsOf(text: string): DataRefs {
  const refs: DataRefs = { actors: [], outputs: [], tokens: [] };
  const walk = (n: Node) => {
    if (n.kind === "con") n.fields.forEach(walk);
    else if (n.kind === "list") n.items.forEach(walk);
    else if (n.kind === "ref") {
      if (n.fn === "keyHash") refs.actors.push(n.arg);
      else if (n.fn === "policyId" || n.fn === "assetName") refs.tokens.push(n.arg);
      else if (n.fn !== "time") refs.outputs.push(n.arg);
    }
  };
  walk(parseExpr(text));
  return refs;
}

export function toData(text: string, ctx: DataContext): Data {
  const build = (n: Node): Data => {
    switch (n.kind) {
      case "con":
        return mConStr(n.n, n.fields.map(build));
      case "list":
        return n.items.map(build);
      case "int":
        return n.value;
      case "bytes":
        return n.hex;
      case "ref":
        switch (n.fn) {
          case "keyHash":
            return ctx.keyHash(n.arg as ActorName);
          case "txHash":
            return ctx.txHash(n.arg);
          case "outputIndex":
            return BigInt(ctx.outputIndex(n.arg));
          case "outRef":
            return mConStr(0, [ctx.txHash(n.arg), BigInt(ctx.outputIndex(n.arg))]);
          case "time": {
            if (!/^-?[0-9]+$/.test(n.arg)) throw new Error(`time(${n.arg}) is not an integer offset in ms`);
            return BigInt(ctx.time(Number(n.arg)));
          }
          case "policyId":
            return ctx.policyId(n.arg);
          default:
            return ctx.assetName(n.arg);
        }
    }
  };
  return build(parseExpr(text));
}

// ------------------------------- Validation ----------------------------------

/**
 * Everything checkable before a run. Returns the problems; empty means the
 * plan can be executed.
 */
export function validatePlan(plan: AttackPlan, options: { existing?: string[] } = {}): string[] {
  const problems: string[] = [];
  const tokens = new Set(plan.tokens.map((t) => t.label));
  const minted = new Set<string>();
  /** Output labels created so far, with who holds them. */
  const outputs = new Map<string, string>(
    // Outputs that exist before the plan (on Preprod, the protocol's Settings UTxO): readable, never spendable.
    (options.existing ?? []).map((label) => [label, "existing"] as const),
  );
  const txLabels = new Set<string>();

  const checkExpr = (where: string, text: string) => {
    let refs: DataRefs;
    try {
      refs = refsOf(text);
    } catch (error) {
      problems.push(`${where}: ${(error as Error).message}`);
      return;
    }
    for (const a of refs.actors) if (!(ACTORS as readonly string[]).includes(a)) problems.push(`${where}: unknown actor "${a}"`);
    for (const t of refs.tokens) if (!tokens.has(t)) problems.push(`${where}: unknown token "${t}"`);
    for (const o of refs.outputs) if (!outputs.has(o)) problems.push(`${where}: output "${o}" is not created before this point`);
  };

  plan.params.forEach((p, i) => {
    // Parameters are applied before any transaction: no output references.
    try {
      const refs = refsOf(p);
      if (refs.outputs.length) problems.push(`params[${i}]: a parameter cannot refer to an output`);
      for (const t of refs.tokens) if (!tokens.has(t)) problems.push(`params[${i}]: unknown token "${t}"`);
    } catch (error) {
      problems.push(`params[${i}]: ${(error as Error).message}`);
    }
  });

  const phases = [
    ["control", plan.control],
    ["setup", plan.setup],
    ["attack", plan.attack],
  ] as const;
  for (const [phase, txs] of phases) {
    for (const tx of txs) {
      const at = `${phase}.${tx.label}`;
      if (txLabels.has(tx.label)) problems.push(`${at}: transaction label used twice`);
      txLabels.add(tx.label);
      if (phase === "attack" && tx.payer !== "attacker") problems.push(`${at}: an attack transaction is paid and signed by the attacker`);
      for (const s of tx.signers) if (s !== tx.payer) problems.push(`${at}: only the payer (${tx.payer}) can sign, not ${s}`);
      if (tx.mint.length && tx.payer !== "admin") problems.push(`${at}: only admin can mint`);
      for (const t of tx.mint) {
        if (!tokens.has(t)) problems.push(`${at}: unknown token "${t}"`);
        else if (minted.has(t)) problems.push(`${at}: token "${t}" is minted twice`);
        minted.add(t);
      }
      const spentHere = new Set<string>();
      for (const s of tx.spend) {
        const holder = outputs.get(s.utxo);
        if (!holder) problems.push(`${at}: spends "${s.utxo}", which is not created before`);
        else if (holder === "script" && !s.redeemer) problems.push(`${at}: spending script output "${s.utxo}" needs a redeemer`);
        else if (holder !== "script" && holder !== tx.payer) problems.push(`${at}: "${s.utxo}" belongs to ${holder}; only the payer's outputs can be spent`);
        if (spentHere.has(s.utxo)) problems.push(`${at}: spends "${s.utxo}" twice`);
        spentHere.add(s.utxo);
        if (s.redeemer) checkExpr(`${at} redeemer`, s.redeemer);
      }
      for (const r of tx.referenceInputs) if (!outputs.has(r)) problems.push(`${at}: reference input "${r}" is not created before`);
      for (const o of tx.outputs) {
        if (o.datum) checkExpr(`${at} output datum`, o.datum);
        for (const t of o.tokens) if (!tokens.has(t)) problems.push(`${at}: output holds unknown token "${t}"`);
      }
      for (const o of tx.outputs) {
        if (!o.label) continue;
        if (outputs.has(o.label)) problems.push(`${at}: output label "${o.label}" used twice`);
        outputs.set(o.label, o.to);
      }
    }
  }
  for (const s of plan.check.spent) if (!outputs.has(s)) problems.push(`check.spent: unknown output "${s}"`);
  if (plan.check.netOutOfScript === undefined && plan.check.paidTo.length === 0) {
    problems.push("check: needs a value predicate (netOutOfScript or paidTo), not only spent outputs");
  }
  return problems;
}

// ------------------------------- The check -----------------------------------

/** What the attack transactions did, as measured once they are on chain. */
export type AttackMetrics = {
  /** Output label -> spent after the attack. */
  spent: Record<string, boolean>;
  /** Lovelace the attack transactions took out of the script (as a decimal string). */
  netOutOfScript: string;
  /** Lovelace the attack transactions paid each actor (decimal strings). */
  paidTo: Partial<Record<ActorName, string>>;
};

export type Check = AttackPlan["check"];

/** Whether every part of a check holds for measured metrics, with the facts. */
export function checkHolds(check: Check, m: AttackMetrics): { holds: boolean; facts: string[] } {
  const facts: string[] = [];
  let holds = true;
  for (const label of check.spent) {
    const spent = m.spent[label] === true;
    facts.push(`${label} ${spent ? "spent" : "still unspent"}`);
    if (!spent) holds = false;
  }
  if (check.netOutOfScript !== undefined) {
    const out = BigInt(m.netOutOfScript);
    facts.push(`the attack took ${out} lovelace out of the script (threshold ${check.netOutOfScript})`);
    if (out < BigInt(check.netOutOfScript)) holds = false;
  }
  for (const p of check.paidTo) {
    const got = BigInt(m.paidTo[p.actor] ?? "0");
    facts.push(`${p.actor} was paid ${got} lovelace (must be under ${p.lessThan})`);
    if (got >= BigInt(p.lessThan)) holds = false;
  }
  return { holds, facts };
}

/**
 * A stricter version of a check: thresholds only move the way that makes the
 * check harder to meet (netOutOfScript up, paidTo.lessThan down, spent only
 * grows). Whatever a reviewer proposes, the result is never looser.
 */
export function tighten(check: Check, proposal: { netOutOfScript?: number | null; paidTo?: { actor: ActorName; lessThan: number }[] }): Check {
  const net =
    proposal.netOutOfScript == null
      ? check.netOutOfScript
      : Math.max(check.netOutOfScript ?? proposal.netOutOfScript, proposal.netOutOfScript);
  const paidTo = check.paidTo.map((p) => {
    const q = proposal.paidTo?.find((x) => x.actor === p.actor);
    return q ? { actor: p.actor, lessThan: Math.min(p.lessThan, q.lessThan) } : p;
  });
  for (const q of proposal.paidTo ?? []) if (!paidTo.some((p) => p.actor === q.actor)) paidTo.push(q);
  return { spent: check.spent, ...(net !== undefined ? { netOutOfScript: net } : {}), paidTo };
}

/** The plan as the report's AttackScenario fields (inputs, outputs, datum, redeemer). */
export function describePlan(plan: AttackPlan) {
  const txs = plan.attack;
  return {
    scriptInputs: Math.max(...txs.map((t) => t.spend.length), 0),
    inputs: txs.flatMap((t) => t.spend.map((s) => `${t.label}: spend ${s.utxo}${s.redeemer ? ` with ${s.redeemer}` : ""}`)),
    outputs: txs.flatMap((t) =>
      t.outputs.map((o) => `${t.label}: ${o.lovelace} lovelace to ${o.to}${o.datum ? `, datum ${o.datum}` : ""}${o.tokens.length ? `, tokens ${o.tokens.join(", ")}` : ""}`),
    ),
    datum: txs.flatMap((t) => t.outputs.flatMap((o) => (o.datum ? [o.datum] : []))).join("; ") || "none",
    redeemer: txs.flatMap((t) => t.spend.flatMap((s) => (s.redeemer ? [s.redeemer] : []))).join("; ") || "none",
  };
}
