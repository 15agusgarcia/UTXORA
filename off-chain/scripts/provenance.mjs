// Writes reports/sentinel/provenance.json: the chain of evidence from the
// source code to the compiled script. The frontend's Script Verification page
// re-checks what it can in the browser against this record.
//
//   source files (sha-256) -> aiken build -> blueprint -> script hash
//
// It also rebuilds the on-chain project in a scratch directory and compares
// the script hashes, to show the build is reproducible.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";

const root = new URL("../../", import.meta.url).pathname;
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const run = (cmd, args, cwd = root) => execFileSync(cmd, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();

function walk(dir, out = []) {
  for (const name of readdirSync(dir).sort()) {
    const path = join(dir, name);
    const info = statSync(path);
    if (name === "build" || name === "node_modules" || name === ".git") continue;
    if (info.isDirectory()) walk(path, out);
    else out.push(path);
  }
  return out;
}

const onChain = join(root, "on-chain");
const sources = [
  ...walk(join(onChain, "validators")),
  ...walk(join(onChain, "lib")),
  join(onChain, "aiken.toml"),
  join(onChain, "aiken.lock"),
]
  .filter((p) => existsSync(p) && /\.(ak|toml|lock)$/.test(p))
  .map((p) => ({ path: relative(root, p), sha256: sha256(readFileSync(p)) }));

// One hash for the whole source tree: the hash of the sorted "path hash" lines.
const sourceTreeSha256 = sha256(sources.map((f) => `${f.path} ${f.sha256}`).join("\n"));

const blueprintPath = join(root, "blueprint", "plutus.json");
if (!existsSync(blueprintPath)) {
  console.error("blueprint/plutus.json not found: run `just build` first.");
  process.exit(1);
}
const blueprintBytes = readFileSync(blueprintPath);
const blueprint = JSON.parse(blueprintBytes);
const summarise = (bp) =>
  bp.validators.map((v) => ({ title: v.title, hash: v.hash, compiledCodeSha256: sha256(v.compiledCode) }));
const validators = summarise(blueprint);

// Rebuild in a scratch directory and compare.
let reproducible = { checked: false, reason: "" };
const scratch = mkdtempSync(join(tmpdir(), "utxora-provenance-"));
try {
  cpSync(onChain, join(scratch, "on-chain"), { recursive: true });
  run("aiken", ["build"], join(scratch, "on-chain"));
  const rebuilt = summarise(JSON.parse(readFileSync(join(scratch, "on-chain", "plutus.json"), "utf8")));
  const same =
    rebuilt.length === validators.length &&
    validators.every((v) => rebuilt.find((r) => r.title === v.title)?.hash === v.hash);
  reproducible = { checked: true, identical: same, validators: rebuilt.length };
} catch (e) {
  reproducible = { checked: false, reason: String(e.stderr ?? e.message).split("\n")[0] };
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

const commit = run("git", ["rev-parse", "HEAD"]);
const dirty = run("git", ["status", "--porcelain", "--", "on-chain"]) !== "";

const record = {
  schema: "utxora-provenance/1",
  generatedAt: new Date().toISOString(),
  repository: { commit, onChainModified: dirty },
  compiler: { name: blueprint.preamble.compiler.name, version: blueprint.preamble.compiler.version, plutus: blueprint.preamble.plutusVersion },
  source: { treeSha256: sourceTreeSha256, files: sources },
  blueprint: { sha256: sha256(blueprintBytes), validators },
  // The vesting script is parameterised with the Settings reference of each
  // deployment, so its final hash is per deployment; this is the base code.
  deployedValidator: "vesting.pausable_vesting.spend",
  reproducibleBuild: reproducible,
};
const outPath = join(root, "reports", "sentinel", "provenance.json");
writeFileSync(outPath, JSON.stringify(record, null, 2) + "\n");
console.log(`wrote ${relative(root, outPath)}: ${sources.length} source files, ${validators.length} validators, reproducible build: ${JSON.stringify(reproducible)}`);
