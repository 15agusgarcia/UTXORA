// Run the Researcher.
//
//   research [--blind] <validator.ak>...   review the given validators
//   research --eval                         review the 8 lab validators blind,
//                                           and score them against the catalog
//
// Options:
//   --engine api|claude-code   api: the Claude API (ant auth login or
//                              ANTHROPIC_API_KEY, billed to the Console org).
//                              claude-code: `claude -p` on your Claude Code
//                              sign-in (uses the plan, no API bill). Default:
//                              api when ANTHROPIC_API_KEY is set, else claude-code.
//   --model <id>               default claude-opus-5-5
//
// Each review is written to reports/sentinel/research/<validator>.json; --eval
// also writes research-eval.json. Every review is one Claude API call.

import { mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import Anthropic from "@anthropic-ai/sdk";

import { summarize } from "./research-eval.js";
import { apiEngine, claudeCodeEngine, research, RESEARCHER_MODEL, type Research } from "./researcher.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const OUT = join(ROOT, "reports/sentinel/research");

const args = process.argv.slice(2);
const option = (name: string) => {
  const i = args.indexOf(name);
  if (i < 0) return undefined;
  const value = args[i + 1];
  args.splice(i, 2);
  return value;
};
const engineName = option("--engine") ?? (process.env.ANTHROPIC_API_KEY ? "api" : "claude-code");
const model = option("--model");
const evalMode = args.includes("--eval");
const blind = evalMode || args.includes("--blind");
const targets = evalMode
  ? ["vulnerable", "fixed"].flatMap((d) =>
      readdirSync(join(ROOT, "on-chain/validators", d))
        .filter((f) => f.endsWith(".ak"))
        .sort()
        .map((f) => `on-chain/validators/${d}/${f}`),
    )
  : args.filter((a) => !a.startsWith("--"));

if (targets.length === 0) {
  console.error("usage: research [--blind] <on-chain/validators/x.ak>... | research --eval");
  process.exit(2);
}

if (engineName !== "api" && engineName !== "claude-code") {
  console.error(`unknown engine "${engineName}": use api or claude-code`);
  process.exit(2);
}
const engine = engineName === "api" ? apiEngine(new Anthropic()) : claudeCodeEngine();
console.log(`Engine: ${engine.name}, model ${model ?? RESEARCHER_MODEL}`);
mkdirSync(OUT, { recursive: true });

async function one(file: string): Promise<Research | undefined> {
  try {
    const r = await research({ engine, root: ROOT, validatorFile: file, blind, model });
    writeFileSync(join(OUT, `${r.validator.replace(/\//g, "__")}.json`), JSON.stringify(r, null, 2) + "\n");
    console.log(`\n${r.validator}${blind ? " (blind)" : ""}: ${r.hypotheses.length} hypotheses`);
    for (const h of r.hypotheses) {
      console.log(`  ${h.category.padEnd(20)} ${h.confidence?.padEnd(6)} ${h.location.file}:${h.location.startLine}-${h.location.endLine}`);
    }
    for (const d of r.dropped) console.log(`  dropped: ${d.reason}`);
    return r;
  } catch (error) {
    // No credentials at all is a plain Error from the client, not an API error.
    const noCredentials = error instanceof Error && error.message.startsWith("Could not resolve authentication");
    if (error instanceof Anthropic.AuthenticationError || noCredentials) {
      console.error("No Claude API credentials: run `ant auth login`, or set ANTHROPIC_API_KEY.");
      process.exit(1);
    }
    console.error(`\n${file}: ${error instanceof Error ? error.message : String(error)}`);
    return undefined;
  }
}

// A few at a time: enough to be quick, few enough for the rate limits.
const results: Research[] = [];
for (let i = 0; i < targets.length; i += 3) {
  for (const r of await Promise.all(targets.slice(i, i + 3).map(one))) if (r) results.push(r);
}

if (evalMode) {
  const summary = summarize(ROOT, results);
  writeFileSync(join(OUT, "research-eval.json"), JSON.stringify(summary, null, 2) + "\n");
  console.log(`\nDetected ${summary.detected} known flaws (blind).`);
  for (const c of summary.cases) console.log(`  ${c.pass ? "PASS" : "FAIL"}  ${c.validator.padEnd(30)} ${c.detail}`);
}
if (results.length < targets.length) process.exit(1);
