// `just regress [--preprod <payer>] [--lab] [--only id,...]`: run the attack
// library again and fail if any attack that used to be rejected now works.
//
//   --preprod <payer>  run the vesting cases against the vesting script built
//                      from the current blueprint, judged by a Preprod node
//                      (Ogmios) and Mesh. Nothing is signed or submitted.
//   --lab              run the lab cases on the local devnet (INDEXER_URL),
//                      against the vulnerable and the fixed validators.
//   --only a,b         only these case ids.
//
// A target that is not asked for is Skipped and reported as such. Every run is
// added to reports/sentinel/regression.json, with the commit and script hash.

import { execSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { config as loadDotenv } from "dotenv";

import { loadLibrary } from "./attack-library.js";
import { executePlan } from "./executor.js";
import { createLab, type Variant } from "./lab.js";
import { connectPreprod, evaluatePlanOnPreprod } from "./preprod-executor.js";
import { type CaseRun, type Got, regress, type Runner } from "./regress.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const args = process.argv.slice(2);
const option = (name: string) => {
  const i = args.indexOf(name);
  if (i < 0) return undefined;
  const value = args[i + 1];
  args.splice(i, 2);
  return value;
};
const payer = option("--preprod");
const only = option("--only")?.split(",");
const wantLab = args.includes("--lab");

const library = loadLibrary(join(ROOT, "off-chain/attack-library")).filter((c) => !only || only.includes(c.id));
if (only) for (const id of only) if (!library.some((c) => c.id === id)) throw new Error(`no case "${id}" in the library`);
console.log(`Attack library: ${library.length} cases`);

const target = payer ? await connectPreprod(payer) : undefined;
if (target) console.log(`Vesting ${target.script.hash} on Preprod, protocol ${target.protocolPaused ? "PAUSED" : "live"}, node via Ogmios (${target.ogmiosSource})`);

let lab: Awaited<ReturnType<typeof createLab>> | undefined;
if (wantLab) {
  for (const path of [join(ROOT, ".env"), join(ROOT, "off-chain/.env.local"), join(ROOT, "off-chain/.env")]) {
    if (existsSync(path)) loadDotenv({ path, override: false });
  }
  const indexerUrl = (process.env.INDEXER_URL ?? "").trim();
  if (!indexerUrl) throw new Error("--lab needs a devnet: `just -f devnet/Justfile dev`");
  lab = await createLab(indexerUrl, (process.env.YACI_ADMIN_URL ?? "http://localhost:10000").trim());
}

const run: Runner = async (c) => {
  if (c.target.kind === "vesting") {
    if (!target) return { got: { vesting: "Skipped" }, observed: "not run: needs --preprod <payer>" };
    const r = await evaluatePlanOnPreprod(target, c.plan);
    return { got: { vesting: r.verdict }, observed: r.observed };
  }
  if (!lab) return { got: { vulnerable: "Skipped", fixed: "Skipped" }, observed: "not run: needs --lab" };
  const got: Record<string, Got> = {};
  const seen: string[] = [];
  for (const variant of ["vulnerable", "fixed"] as Variant[]) {
    const r = await executePlan(lab, variant, c.target.validator, c.plan);
    got[variant] = r.verdict;
    seen.push(`${variant}: ${r.observed.slice(0, 160)}`);
  }
  return { got, observed: seen.join(" | ") };
};

const results = await regress(library, run);
const MARK = { pass: "PASS      ", regression: "REGRESSION", error: "ERROR     ", skipped: "skipped   " } as const;
for (const r of results) {
  console.log(`${MARK[r.status]} ${r.id.padEnd(46)} ${Object.entries(r.got).map(([k, v]) => `${k}=${v}`).join(" ")}`);
  if (r.status === "regression" || r.status === "error") console.log(`           expected ${Object.entries(r.expected).map(([k, v]) => `${k}=${v}`).join(" ")}; ${r.observed.slice(0, 240)}`);
}
const count = (s: CaseRun["status"]) => results.filter((r) => r.status === s).length;
console.log(`\n${count("pass")} passed, ${count("regression")} regressions, ${count("error")} errors, ${count("skipped")} skipped.`);

// The ledger: what was run, against which version.
const sh = (cmd: string) => {
  try {
    return execSync(cmd, { cwd: ROOT, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
  } catch {
    return "";
  }
};
const file = join(ROOT, "reports/sentinel/regression.json");
const previous = existsSync(file) ? (JSON.parse(readFileSync(file, "utf-8")).runs as unknown[]) : [];
mkdirSync(dirname(file), { recursive: true });
writeFileSync(
  file,
  `${JSON.stringify(
    {
      schema: "utxora-regression/1",
      runs: [
        ...previous.slice(-49),
        {
          ranAt: new Date().toISOString(),
          commit: sh("git rev-parse HEAD") || undefined,
          onChainModified: sh("git status --porcelain on-chain") !== "",
          vestingScriptHash: target?.script.hash,
          evaluators: target ? ["MeshJS local", `Preprod node via Ogmios (${target.ogmiosSource})`] : undefined,
          lab: lab ? "local Yaci devnet" : undefined,
          only: only ?? undefined,
          summary: { pass: count("pass"), regression: count("regression"), error: count("error"), skipped: count("skipped") },
          results,
        },
      ],
    },
    null,
    2,
  )}\n`,
);
process.exit(count("regression") + count("error") > 0 ? 1 : 0);
