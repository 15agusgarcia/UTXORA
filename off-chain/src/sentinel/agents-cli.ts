// `just sentinel-agents`: the whole multi-agent pipeline in one command.
//
//   sentinel-agents [--engine api|claude-code] [--model id] [--runs N]
//                   [--no-remediation] [--not-blind] [validator.ak ...]
//
// With no validators, takes the four lab vulnerable ones (blind). Needs the
// devnet (`just -f devnet/Justfile dev`) and, for remediation, aiken. Writes
// reports/sentinel/agents/{run.json, security-report.json, security-report.md}.

import { execSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { config as loadDotenv } from "dotenv";

import { engineFromName } from "./engine.js";
import { createLab } from "./lab.js";
import { agentReport, orchestrate } from "./orchestrator.js";
import { renderMarkdown } from "./report.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const OUT = join(ROOT, "reports/sentinel/agents");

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
const remediation = !args.includes("--no-remediation");
const blind = !args.includes("--not-blind");
const files = args.filter((a) => !a.startsWith("--"));
const validatorFiles = files.length
  ? files
  : readdirSync(join(ROOT, "on-chain/validators/vulnerable"))
      .filter((f) => f.endsWith(".ak"))
      .sort()
      .map((f) => `on-chain/validators/vulnerable/${f}`);

for (const path of [join(ROOT, ".env"), join(ROOT, "off-chain/.env.local"), join(ROOT, "off-chain/.env")]) {
  if (existsSync(path)) loadDotenv({ path, override: false });
}
const indexerUrl = (process.env.INDEXER_URL ?? "").trim();
if (!indexerUrl) {
  console.error("No devnet: start one with `just -f devnet/Justfile dev`.");
  process.exit(1);
}

console.log(`Engine: ${engine.name}, model ${model ?? "default"}${blind ? ", blind" : ""}`);
const lab = await createLab(indexerUrl, (process.env.YACI_ADMIN_URL ?? "http://localhost:10000").trim());
const run = await orchestrate({ engine, root: ROOT, validatorFiles, lab, blind, model, runs, remediation, log: console.log });

let sourceCommit = "unknown";
try {
  sourceCommit = execSync("git rev-parse HEAD", { cwd: ROOT }).toString().trim();
} catch {
  // not a git checkout
}
const report = agentReport(run, ROOT, sourceCommit);
mkdirSync(OUT, { recursive: true });
const json = (v: unknown) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() : x), 2) + "\n";
writeFileSync(join(OUT, "run.json"), json(run));
writeFileSync(join(OUT, "security-report.json"), json(report));
writeFileSync(join(OUT, "security-report.md"), renderMarkdown(report));

console.log(`\n${report.summary.confirmed} confirmed findings, ${report.summary.fixedRejected} rejected by their proposed fix; ${report.audit.length} other attacks.`);
for (const e of run.errors) console.log(`  not completed: ${e}`);
console.log("Wrote reports/sentinel/agents/{run.json, security-report.json, security-report.md}");
