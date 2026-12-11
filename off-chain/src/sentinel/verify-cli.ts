// Run the Security Verifier on the last executed attacks.
//
//   verify [--engine api|claude-code] [--model id]
//
// Reads reports/sentinel/attacks/results.json (from `attack --execute`) and
// the plans beside it; writes reports/sentinel/attacks/verified.json.

import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { engineFromName } from "./engine.js";
import type { PlanResult } from "./executor.js";
import type { Generation } from "./generator.js";
import { finalVerdict, review, type Verified } from "./verifier.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const OUT = join(ROOT, "reports/sentinel/attacks");

const args = process.argv.slice(2);
const option = (name: string) => {
  const i = args.indexOf(name);
  return i < 0 ? undefined : args[i + 1];
};
const engine = await engineFromName(option("--engine"));
const model = option("--model");
console.log(`Engine: ${engine.name}, model ${model ?? "default"}`);

type Row = { hypothesisId: string; plan: number; title: string } & Record<string, PlanResult | unknown>;
const executed = JSON.parse(readFileSync(join(OUT, "results.json"), "utf-8")) as { executedAt: string; results: Row[] };
const generations = readdirSync(OUT)
  .filter((f) => f.startsWith("vulnerable__") && f.endsWith(".json"))
  .flatMap((f) => JSON.parse(readFileSync(join(OUT, f), "utf-8")) as Generation[]);

const verified = await Promise.all(
  executed.results.map(async (row): Promise<(Verified & { model: string; usage: unknown }) | undefined> => {
    const g = generations.find((x) => x.hypothesis.id === row.hypothesisId);
    const plan = g?.plans[row.plan - 1]?.plan;
    if (!g || !plan) {
      console.error(`${row.hypothesisId} #${row.plan}: plan not found`);
      return undefined;
    }
    const results = { vulnerable: row.vulnerable as PlanResult, fixed: row.fixed as PlanResult };
    try {
      const r = await review({ engine, root: ROOT, validatorFile: g.validatorFile, blind: g.blind, hypothesis: g.hypothesis, plan, results, model });
      const variants: Verified["variants"] = {};
      let check = plan.check;
      for (const [variant, result] of Object.entries(results)) {
        const f = finalVerdict(result, plan, r.review);
        variants[variant] = { executed: result.verdict, final: f.final, reason: f.reason };
        check = f.check;
      }
      return { hypothesisId: row.hypothesisId, plan: row.plan, title: row.title, review: r.review, check, variants, model: r.model, usage: r.usage };
    } catch (error) {
      console.error(`${row.hypothesisId} #${row.plan}: ${(error as Error).message}`);
      return undefined;
    }
  }),
);

const done = verified.filter((v) => v !== undefined);
writeFileSync(
  join(OUT, "verified.json"),
  JSON.stringify({ verifiedAt: new Date().toISOString(), executedAt: executed.executedAt, engine: engine.name, results: done }, null, 2) + "\n",
);
console.log("\nexecuted -> final (vulnerable | fixed)");
for (const v of done) {
  const cell = (k: string) => `${v.variants[k]!.executed}${v.variants[k]!.final !== v.variants[k]!.executed ? ` -> ${v.variants[k]!.final}` : ""}`;
  console.log(`  ${`${v.hypothesisId} #${v.plan}`.padEnd(52)} ${cell("vulnerable")} | ${cell("fixed")}`);
  if (!v.review.checkSound) console.log(`      check tightened: ${JSON.stringify(v.check)}`);
  for (const k of ["vulnerable", "fixed"]) {
    if (v.variants[k]!.final !== v.variants[k]!.executed) console.log(`      ${k}: ${v.variants[k]!.reason.slice(0, 260)}`);
  }
}
if (done.length < executed.results.length) process.exit(1);
