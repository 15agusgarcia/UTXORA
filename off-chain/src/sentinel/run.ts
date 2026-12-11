// `just sentinel`: run every attack against both variants on the local devnet
// and write the evidence to ../reports/sentinel/lab-results.json.

import { execSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";

import { config as loadDotenv } from "dotenv";

import { createLab, VARIANTS } from "./lab.js";
import { SCENARIOS } from "./scenarios.js";
import { auditVesting } from "./vesting-audit.js";

for (const path of ["../.env", ".env.local", ".env"]) {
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
for (const scenario of SCENARIOS) {
  for (const variant of VARIANTS) {
    const result = await scenario.run(lab, variant);
    results.push({ id: scenario.id, title: scenario.title, variant, ...result });
    console.log(`${scenario.title} (${variant}): ${result.verdict}`);
    if (result.verdict !== "Confirmed") console.log(`  ${result.observed.split("\n")[0]}`);
  }
}

for (const result of await auditVesting(lab)) {
  results.push({ variant: "utxora", ...result });
  console.log(`Vesting, ${result.title}: ${result.verdict}`);
  if (result.verdict !== "Rejected") console.log(`  ${result.observed.split("\n")[0]}`);
}

// The code that ran, so the report can say which version its evidence is for.
let commit: string | undefined;
let dirty: boolean | undefined;
try {
  commit = execSync("git rev-parse HEAD").toString().trim();
  dirty = execSync("git status --porcelain -- ../on-chain ../off-chain/src").toString().trim() !== "";
} catch {
  // not a git checkout
}

mkdirSync("../reports/sentinel", { recursive: true });
writeFileSync(
  "../reports/sentinel/lab-results.json",
  `${JSON.stringify(
    {
      executedAt: new Date().toISOString(),
      environment: "local Yaci devnet",
      evaluator: "MeshJS local script evaluation (a Rejected attack is never submitted)",
      commit,
      dirty,
      results,
    },
    null,
    2,
  )}\n`,
);
