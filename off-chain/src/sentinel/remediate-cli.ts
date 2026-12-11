// Run Remediation & Regression on every validator with a Confirmed attack in
// the last verification (reports/sentinel/attacks/verified.json).
//
//   remediate [--engine api|claude-code] [--model id] [--runs N] [validator ...]
//
// For each: a proposed fix, built and tested in an isolated copy of on-chain/,
// then every attack plan of that validator re-run on the devnet against the
// patched code (N times each, default 2: input order can change an outcome).
// Writes reports/sentinel/remediation/<validator>.{json,patch}. Nothing in the
// repository's on-chain/ is changed.

import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { config as loadDotenv } from "dotenv";

import { engineFromName } from "./engine.js";
import { executePlan, type PlanResult } from "./executor.js";
import type { Generation } from "./generator.js";
import { createLab } from "./lab.js";
import type { Verdict } from "./model.js";
import { remediate } from "./remediation.js";
import type { Verified } from "./verifier.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const ATTACKS = join(ROOT, "reports/sentinel/attacks");
const OUT = join(ROOT, "reports/sentinel/remediation");

const args = process.argv.slice(2);
const option = (name: string) => {
  const i = args.indexOf(name);
  if (i < 0) return undefined;
  const value = args[i + 1];
  args.splice(i, 2);
  return value;
};
const engine = await engineFromName(option("--engine"));
const model = option("--model");
const runs = Number(option("--runs") ?? "2");
const only = args.filter((a) => !a.startsWith("--"));
console.log(`Engine: ${engine.name}, model ${model ?? "default"}`);

const verified = JSON.parse(readFileSync(join(ATTACKS, "verified.json"), "utf-8")) as { results: Verified[] };
const generations = readdirSync(ATTACKS)
  .filter((f) => f.startsWith("vulnerable__") && f.endsWith(".json"))
  .flatMap((f) => JSON.parse(readFileSync(join(ATTACKS, f), "utf-8")) as Generation[]);
const planOf = (hypothesisId: string, n: number) => generations.find((g) => g.hypothesis.id === hypothesisId)?.plans[n - 1]?.plan;

/** Validator -> its Confirmed (hypothesis, plan) pairs. */
const confirmed = new Map<string, { gen: Generation; plan: number }[]>();
for (const v of verified.results) {
  if (v.variants.vulnerable?.final !== "Confirmed") continue;
  const gen = generations.find((g) => g.hypothesis.id === v.hypothesisId);
  if (!gen) continue;
  const validator = gen.hypothesis.validator;
  if (only.length && !only.includes(validator)) continue;
  confirmed.set(validator, [...(confirmed.get(validator) ?? []), { gen, plan: v.plan }]);
}
if (confirmed.size === 0) {
  console.log("Nothing Confirmed to remediate.");
  process.exit(0);
}

for (const path of [join(ROOT, ".env"), join(ROOT, "off-chain/.env.local"), join(ROOT, "off-chain/.env")]) {
  if (existsSync(path)) loadDotenv({ path, override: false });
}
const indexerUrl = (process.env.INDEXER_URL ?? "").trim();
if (!indexerUrl) {
  console.error("No devnet: start one with `just -f devnet/Justfile dev`.");
  process.exit(1);
}
const lab = await createLab(indexerUrl, (process.env.YACI_ADMIN_URL ?? "http://localhost:10000").trim());
mkdirSync(OUT, { recursive: true });

let failed = false;
for (const [validator, items] of confirmed) {
  const name = validator.replace(/^vulnerable\//, "");
  const first = items[0]!.gen;
  console.log(`\n== ${validator}: ${items.length} confirmed`);
  let result;
  try {
    result = await remediate({
      engine,
      root: ROOT,
      validatorFile: first.validatorFile,
      title: `${validator}.${name}.spend`,
      blind: first.blind,
      findings: items.map((i) => ({ hypothesis: i.gen.hypothesis, plan: planOf(i.gen.hypothesis.id, i.plan)! })),
      model,
    });
  } catch (error) {
    console.error(`  ${(error as Error).message}`);
    failed = true;
    continue;
  }
  console.log(`  built: ${result.built}${result.attempts.length > 1 ? " (second attempt)" : ""}`);
  if (result.tests) {
    console.log(`  aiken tests: ${result.tests.regressions.length} regressions, ${result.tests.expectedChanges.length} expected changes`);
    for (const t of result.tests.regressions) console.log(`    REGRESSION ${t}`);
    for (const t of result.tests.unexpectedlyStillPassing) console.log(`    still passing, though declared to change: ${t}`);
  }

  // Re-run every plan of this validator against the patched code.
  const regression: {
    hypothesisId: string;
    plan: number;
    title: string;
    before: Verdict;
    patched: { verdict: Verdict; observed: string }[];
    outcome: string;
  }[] = [];
  if (result.compiledCode) {
    for (const g of generations.filter((x) => x.hypothesis.validator === validator)) {
      for (const [i, { plan, problems }] of g.plans.entries()) {
        if (problems.length) continue;
        const before = verified.results.find((v) => v.hypothesisId === g.hypothesis.id && v.plan === i + 1)?.variants.vulnerable?.final ?? "Inconclusive";
        const patched: PlanResult[] = [];
        for (let r = 0; r < runs; r++) patched.push(await executePlan(lab, "vulnerable", name, plan, result.compiledCode));
        const verdicts = patched.map((p) => p.verdict);
        const controlBroken = patched.some((p) => p.verdict === "Execution Error" && p.observed.startsWith("setup or control failed"));
        const outcome = controlBroken
          ? "honest use broken"
          : verdicts.includes("Confirmed")
            ? before === "Confirmed" ? "still vulnerable" : "now vulnerable"
            : verdicts.every((v) => v === "Rejected")
              ? before === "Confirmed" ? "fixed" : "rejected"
              : "unclear";
        regression.push({
          hypothesisId: g.hypothesis.id,
          plan: i + 1,
          title: plan.title,
          before,
          patched: patched.map((p) => ({ verdict: p.verdict, observed: p.observed.split("\n")[0]! })),
          outcome,
        });
        console.log(`  ${`${g.hypothesis.id} #${i + 1}`.padEnd(52)} ${before} -> ${verdicts.join(", ")}: ${outcome}`);
        if (outcome === "honest use broken" || outcome === "unclear") console.log(`      ${patched.find((p) => p.verdict !== "Rejected")!.observed.slice(0, 240)}`);
      }
    }
  }
  const fixedAll = items.every((i) => regression.find((r) => r.hypothesisId === i.gen.hypothesis.id && r.plan === i.plan)?.outcome === "fixed");
  const regressions = [
    ...(result.tests?.regressions ?? []).map((t) => `aiken test ${t} fails`),
    ...regression.filter((r) => r.outcome === "honest use broken" || r.outcome === "now vulnerable").map((r) => `${r.hypothesisId} #${r.plan}: ${r.outcome}`),
  ];
  const summary = { fixesConfirmed: fixedAll, regressions };
  console.log(`  => ${fixedAll ? "every confirmed attack is rejected" : "NOT every confirmed attack is rejected"}; ${regressions.length} regressions`);
  if (!fixedAll || regressions.length) failed = true;

  const base = join(OUT, validator.replace(/\//g, "__"));
  const { compiledCode: _code, ...saved } = result;
  writeFileSync(`${base}.json`, JSON.stringify({ ...saved, regression, summary }, null, 2) + "\n");
  writeFileSync(`${base}.patch`, result.diff);
}
process.exit(failed ? 1 : 0);
