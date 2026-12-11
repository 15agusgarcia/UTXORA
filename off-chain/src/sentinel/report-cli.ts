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
writeFileSync(resolve(root, "reports/sentinel/security-report.md"), renderMarkdown(report));
const s = report.summary;
console.log(
  `Security report: ${s.confirmed} confirmed, ${s.fixedRejected} rejected by their fix, ` +
    `vesting ${s.auditRejected}/${s.auditTotal} rejected.`,
);
console.log("  reports/sentinel/security-report.json");
console.log("  reports/sentinel/security-report.md");
