// `just sentinel-report`: turn the last run (reports/sentinel/lab-results.json)
// into reports/sentinel/security-report.{json,md}. Needs no devnet.

import { execSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { buildReport, type RawRun, renderMarkdown } from "./report.js";

const root = resolve("..");
const input = resolve(root, "reports/sentinel/lab-results.json");
if (!existsSync(input)) {
  console.error("No run yet: start a devnet and run `just -f off-chain/Justfile sentinel`.");
  process.exit(1);
}

const run = JSON.parse(readFileSync(input, "utf-8")) as RawRun;
let sourceCommit = "unknown";
try {
  sourceCommit = execSync("git rev-parse HEAD", { cwd: root }).toString().trim();
} catch {
  // not a git checkout
}

const report = buildReport({ root, run, sourceCommit });
writeFileSync(resolve(root, "reports/sentinel/security-report.json"), `${JSON.stringify(report, null, 2)}\n`);
// The node's verdicts (`just sentinel-preprod`), when that run exists.
let nodeSection = "";
const preprodFile = resolve(root, "reports/sentinel/preprod-results.json");
if (existsSync(preprodFile)) {
  const p = JSON.parse(readFileSync(preprodFile, "utf-8")) as {
    executedAt: string;
    protocolPaused: boolean;
    note: string;
    results: { title: string; verdict: string; local: { result: string }; node: { result: string } }[];
  };
  nodeSection = [
    "",
    "## Node evaluation on Preprod",
    "",
    `Each attack is judged by Mesh's local evaluator and by a Preprod node through Ogmios. ${p.note}`,
    "",
    `Run: ${p.executedAt}, protocol ${p.protocolPaused ? "paused" : "live"}.`,
    "",
    "| Attack | Local | Node | Verdict |",
    "|--------|-------|------|---------|",
    ...p.results.map((r) => `| ${r.title} | ${r.local.result} | ${r.node.result} | ${r.verdict} |`),
    "",
  ].join("\n");
}
writeFileSync(resolve(root, "reports/sentinel/security-report.md"), renderMarkdown(report) + nodeSection);
const s = report.summary;
console.log(
  `Security report: ${s.confirmed} confirmed, ${s.fixedRejected} rejected by their fix, ` +
    `vesting ${s.auditRejected}/${s.auditTotal} rejected.`,
);
console.log("  reports/sentinel/security-report.json");
console.log("  reports/sentinel/security-report.md");
