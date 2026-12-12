// The attack library: every attack Sentinel knows, as one file under
// off-chain/attack-library/, so it can be run again against any later version
// of a contract (`just regress`). A case is an AttackPlan (data, never code)
// plus what must hold: the verdict it must get, and where it came from.
// See ../../../spec/sentinel.md, "Attack library and regression".

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { z } from "zod";

import { AttackPlan, validatePlan } from "./attack-plan.js";

const VERDICT = z.enum(["Confirmed", "Rejected", "Inconclusive", "Execution Error"]);
const CATEGORY = z.enum(["datum-hijacking", "missing-utxo-auth", "double-satisfaction", "unchecked-inputs"]);

export const AttackCase = z
  .object({
    schema: z.literal("utxora-attack-case/1"),
    id: z.string().regex(/^[a-z0-9][a-z0-9_-]*$/, "lowercase letters, digits, - and _"),
    title: z.string().min(1),
    category: CATEGORY.optional(),
    /** The rule of the contract the attack tries to break. */
    invariant: z.string().min(1),
    source: z.enum(["manual", "researcher", "finding"]).describe("Who wrote it, or the finding it came from."),
    addedAt: z.string(),
    target: z.discriminatedUnion("kind", [
      z.object({ kind: z.literal("vesting") }),
      z.object({ kind: z.literal("lab"), validator: z.string().regex(/^[a-z_]+$/) }),
    ]),
    /** The verdict each run must get. vesting: `vesting`; lab: `vulnerable` and `fixed`. */
    expect: z.object({ vesting: VERDICT, vulnerable: VERDICT, fixed: VERDICT }).partial(),
    /**
     * For a lab case whose attack works only in an input order the chain decides
     * (by the hash of the setup transactions): the vulnerable run may try this
     * many times until it is Confirmed, and the fixed run must reject every time.
     */
    attempts: z.number().int().min(2).max(12).optional(),
    note: z.string().optional(),
    plan: AttackPlan,
  })
  .superRefine((c, ctx) => {
    if (c.attempts && (c.target.kind !== "lab" || c.expect.vulnerable !== "Confirmed")) {
      ctx.addIssue({ code: "custom", message: "attempts only applies to a lab case that expects Confirmed on the vulnerable validator" });
    }
    const want = c.target.kind === "vesting" ? ["vesting"] : ["vulnerable", "fixed"];
    const have = Object.keys(c.expect).sort();
    if (have.join() !== [...want].sort().join()) {
      ctx.addIssue({ code: "custom", message: `a ${c.target.kind} case expects ${want.join(" and ")}, not ${have.join(", ") || "nothing"}` });
    }
  });
export type AttackCase = z.infer<typeof AttackCase>;

export const LIBRARY_DIR = "attack-library";

/** Every case in `dir`, checked: a bad file is an error, never silently skipped. */
export function loadLibrary(dir = LIBRARY_DIR): AttackCase[] {
  const cases: AttackCase[] = [];
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".json")).sort()) {
    const parsed = AttackCase.safeParse(JSON.parse(readFileSync(join(dir, file), "utf-8")));
    if (!parsed.success) throw new Error(`${file}: ${parsed.error.issues.map((i) => `${i.path.join(".")} ${i.message}`).join("; ")}`);
    const c = parsed.data;
    if (file !== `${c.id}.json`) throw new Error(`${file}: the id is "${c.id}", so the file must be ${c.id}.json`);
    const problems = validatePlan(c.plan, c.target.kind === "vesting" ? { existing: ["settings"] } : {});
    if (problems.length) throw new Error(`${file}: invalid plan: ${problems.join("; ")}`);
    cases.push(c);
  }
  return cases;
}
