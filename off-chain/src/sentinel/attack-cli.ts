// Run the Attack Generator on the Researcher's hypotheses, and optionally the
// plans on the lab devnet.
//
//   attack [--engine api|claude-code] [--model id] [--execute] [research.json ...]
//   attack --saved --execute        run the plans already in reports/sentinel/attacks/
//   attack --preprod <payer> [--saved] [research.json ...]
//                                   plans for the deployed vesting, judged by a
//                                   Preprod node (Ogmios) and Mesh; nothing is
//                                   signed or submitted. <payer> is an address
//                                   with a few tADA for the fee drafts.
//   attack --preprod <payer> --reference   the vesting cases of the attack library, no model
//
// With no files, takes every reports/sentinel/research/vulnerable__*.json.
// Plans go to reports/sentinel/attacks/<validator>.json. --execute (needs the
// devnet: `just -f devnet/Justfile dev`) runs each runnable plan against the
// vulnerable validator and against its fixed version, and writes
// reports/sentinel/attacks/results.json.

import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { config as loadDotenv } from "dotenv";

import { loadLibrary } from "./attack-library.js";
import { engineFromName } from "./engine.js";
import { validatePlan } from "./attack-plan.js";
import { executePlan } from "./executor.js";
import { generate, type Generation } from "./generator.js";
import { createLab, type Variant } from "./lab.js";
import type { Research } from "./researcher.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const RESEARCH = join(ROOT, "reports/sentinel/research");
const OUT = join(ROOT, "reports/sentinel/attacks");

const args = process.argv.slice(2);
const option = (name: string) => {
  const i = args.indexOf(name);
  if (i < 0) return undefined;
  const value = args[i + 1];
  args.splice(i, 2);
  return value;
};
const engineName = option("--engine");
const model = option("--model");
const preprodPayer = option("--preprod");
const preprod = preprodPayer !== undefined;
const execute = args.includes("--execute");
const saved = args.includes("--saved");
const reference = args.includes("--reference");
const files = args.filter((a) => !a.startsWith("--"));
const isLabFile = (f: string) => /^(vulnerable|fixed)__/.test(f);
const inputs = files.length
  ? files
  : readdirSync(RESEARCH)
      .filter((f) => f.endsWith(".json") && f !== "research-eval.json" && (preprod ? !isLabFile(f) : f.startsWith("vulnerable__")))
      .sort()
      .map((f) => join(RESEARCH, f));

if (reference && !preprod) {
  console.error("--reference needs --preprod <payer>");
  process.exit(2);
}
// With --reference no model runs: the plans are the hand-written ones.
const engine = reference ? undefined! : await engineFromName(engineName);
if (!reference) console.log(`Engine: ${engine.name}, model ${model ?? "default"}`);
mkdirSync(OUT, { recursive: true });

// ------------------------------- Generate ------------------------------------

const generations: Generation[] = [];
if (reference) {
  for (const r of loadLibrary(join(ROOT, "off-chain/attack-library")).filter((c) => c.target.kind === "vesting")) {
    generations.push({
      schema: "sentinel-attacks/1",
      hypothesis: {
        id: r.id,
        category: r.category ?? "unchecked-inputs",
        validator: "vesting",
        location: { file: "on-chain/validators/vesting.ak", startLine: 1, endLine: 1, excerpt: "" },
        explanation: r.invariant,
        conditions: [],
        origin: "catalog",
      },
      validatorFile: "on-chain/validators/vesting.ak",
      blind: false,
      engine: "hand-written",
      model: "none",
      generatedAt: new Date().toISOString(),
      plans: [{ plan: r.plan, problems: validatePlan(r.plan, { existing: ["settings"] }) }],
      retried: false,
      notes: "",
      usage: [],
    });
  }
  console.log(`Loaded ${generations.length} vesting cases from the attack library.`);
} else if (saved) {
  for (const f of readdirSync(OUT).filter((f) => (preprod ? f.startsWith("preprod__") && f !== "preprod-results.json" : f.startsWith("vulnerable__")) && f.endsWith(".json")).sort()) {
    generations.push(...(JSON.parse(readFileSync(join(OUT, f), "utf-8")) as Generation[]));
  }
  console.log(`Loaded ${generations.length} saved generations.`);
}
for (const file of saved || reference ? [] : inputs) {
  const research = JSON.parse(readFileSync(file, "utf-8")) as Research;
  const results = await Promise.all(
    research.hypotheses.map(async (hypothesis) => {
      try {
        return await generate({
          engine,
          root: ROOT,
          validatorFile: research.validatorFile,
          hypothesis,
          blind: research.blind,
          model,
          ...(preprod ? { target: "preprod" as const } : {}),
        });
      } catch (error) {
        console.error(`${hypothesis.id}: ${(error as Error).message}`);
        return undefined;
      }
    }),
  );
  const done = results.filter((g): g is Generation => g !== undefined);
  generations.push(...done);
  writeFileSync(join(OUT, `${preprod ? "preprod__" : ""}${research.validator.replace(/\//g, "__")}.json`), JSON.stringify(done, null, 2) + "\n");
  for (const g of done) {
    console.log(`\n${g.hypothesis.id}${g.retried ? " (retried)" : ""}`);
    for (const p of g.plans) {
      console.log(`  ${p.problems.length ? "INVALID" : "ok     "} ${p.plan.title}`);
      for (const problem of p.problems) console.log(`          ${problem}`);
    }
  }
}

if (preprod) {
  const { connectPreprod, evaluatePlanOnPreprod } = await import("./preprod-executor.js");
  const target = await connectPreprod(preprodPayer!);
  console.log(`\nPreprod: vesting ${target.script.hash}, protocol ${target.protocolPaused ? "PAUSED" : "live"}, node via Ogmios (${target.ogmiosSource})`);
  const rows = [];
  for (const g of generations) {
    for (const [i, { plan, problems }] of g.plans.entries()) {
      if (problems.length) continue;
      const result = await evaluatePlanOnPreprod(target, plan);
      rows.push({ hypothesisId: g.hypothesis.id, category: g.hypothesis.category, plan: i + 1, title: plan.title, ...result });
      console.log(`  ${g.hypothesis.id} #${i + 1}: ${result.verdict.padEnd(15)} ${plan.title}`);
      if (result.verdict !== "Rejected") console.log(`      ${result.observed.slice(0, 300)}`);
    }
  }
  writeFileSync(
    join(OUT, "preprod-results.json"),
    JSON.stringify(
      {
        executedAt: new Date().toISOString(),
        environment: "Cardano Preprod via Demeter",
        note: "Nothing was signed or submitted. Outputs a plan creates are hypothetical; the Settings UTxO is real. Confirmed means both evaluators accept the attack.",
        vestingScriptHash: target.script.hash,
        protocolPaused: target.protocolPaused,
        results: rows,
      },
      (_, v) => (typeof v === "bigint" ? v.toString() : v),
      2,
    ) + "\n",
  );
  console.log("\nWrote reports/sentinel/attacks/preprod-results.json");
  process.exit(rows.some((r) => r.verdict === "Confirmed") ? 1 : 0);
}

if (!execute) process.exit(0);

// ------------------------------- Execute -------------------------------------

for (const path of [join(ROOT, ".env"), join(ROOT, "off-chain/.env.local"), join(ROOT, "off-chain/.env")]) {
  if (existsSync(path)) loadDotenv({ path, override: false });
}
const indexerUrl = (process.env.INDEXER_URL ?? "").trim();
const adminUrl = (process.env.YACI_ADMIN_URL ?? "http://localhost:10000").trim();
if (!indexerUrl) {
  console.error("No devnet: start one with `just -f devnet/Justfile dev`.");
  process.exit(1);
}
const lab = await createLab(indexerUrl, adminUrl);

const results = [];
console.log("\nExecution (vulnerable / fixed):");
for (const g of generations) {
  const match = /^vulnerable\/(\w+)$/.exec(g.hypothesis.validator);
  if (!match) {
    console.log(`  ${g.hypothesis.id}: not a lab validator, skipped`);
    continue;
  }
  const name = match[1]!;
  for (const [i, { plan, problems }] of g.plans.entries()) {
    if (problems.length) continue;
    const row: Record<string, unknown> = { hypothesisId: g.hypothesis.id, category: g.hypothesis.category, plan: i + 1, title: plan.title };
    for (const variant of ["vulnerable", "fixed"] as Variant[]) {
      const r = await executePlan(lab, variant, name, plan);
      row[variant] = r;
    }
    results.push(row);
    const v = row.vulnerable as { verdict: string; observed: string };
    const f = row.fixed as { verdict: string; observed: string };
    console.log(`  ${g.hypothesis.id} #${i + 1}: ${v.verdict} / ${f.verdict}   ${plan.title}`);
    for (const [variant, r] of [["vulnerable", v], ["fixed", f]] as const) {
      if (r.verdict !== "Confirmed" && r.verdict !== "Rejected") console.log(`      ${variant}: ${r.observed.slice(0, 300)}`);
    }
  }
}
writeFileSync(
  join(OUT, "results.json"),
  JSON.stringify({ executedAt: new Date().toISOString(), environment: "local Yaci devnet", results }, (_, v) => (typeof v === "bigint" ? v.toString() : v), 2) + "\n",
);
