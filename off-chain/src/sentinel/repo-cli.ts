// `just sentinel-repo <github-url>`: research the Aiken validators of a public
// repository (Option A, step 1). Nothing is executed on a chain.
//
//   sentinel-repo <https://github.com/owner/repo[/tree/ref[/path]]>
//                 [--engine api|claude-code] [--model id] [--max N] [--allow-unlicensed]
//
// Clones into .sentinel/repos/ (git-ignored) and writes
// reports/sentinel/external/<owner>__<repo>/{summary.json, report.md, research/}.

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { engineFromName } from "./engine.js";
import { buildProject, fetchRepo, findLicense, findProjects, parseRepoUrl } from "./external.js";
import { renderRepoReport, type RepoSummary } from "./repo-report.js";
import { research, type Research } from "./researcher.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");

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
const max = Number(option("--max") ?? "10");
const allowUnlicensed = args.includes("--allow-unlicensed");
const url = args.find((a) => !a.startsWith("--"));
if (!url) {
  console.error("usage: sentinel-repo <https://github.com/owner/repo> [--engine …] [--model …] [--max N] [--allow-unlicensed]");
  process.exit(2);
}

const ref = parseRepoUrl(url);
const slug = `${ref.owner}__${ref.repo}`;
const OUT = join(ROOT, "reports/sentinel/external", slug);
console.log(`Fetching github.com/${ref.owner}/${ref.repo}${ref.ref ? ` at ${ref.ref}` : ""} ...`);
const { dir, commit } = await fetchRepo(ref, join(ROOT, ".sentinel/repos"));
const { projects, languages } = findProjects(dir, ref.path);
const license = findLicense(dir, projects.map((p) => p.dir));
console.log(`Commit ${commit.slice(0, 12)}; license ${license.id ?? license.kind}${license.source ? ` (${license.source})` : ""}`);
console.log(`Aiken projects: ${projects.length}; validators: ${projects.reduce((n, p) => n + p.validators.length, 0)}; languages: ${languages.join(", ") || "none recognised"}`);

const summary: RepoSummary = {
  schema: "sentinel-repo/1",
  url,
  repository: `${ref.owner}/${ref.repo}`,
  ref: ref.ref,
  path: ref.path,
  commit,
  analyzedAt: new Date().toISOString(),
  license,
  languages,
  projects: projects.map((p) => ({ ...p, build: undefined })),
  research: [],
  skipped: [],
  errors: [],
};

const write = () => {
  mkdirSync(join(OUT, "research"), { recursive: true });
  writeFileSync(join(OUT, "summary.json"), JSON.stringify(summary, null, 2) + "\n");
  writeFileSync(join(OUT, "report.md"), renderRepoReport(summary));
};

if (license.kind !== "permissive" && license.kind !== "copyleft" && !allowUnlicensed) {
  summary.errors.push(
    `No recognised license (${license.id ?? license.kind}). Not analysed: check the terms, then rerun with --allow-unlicensed if analysing it is allowed.`,
  );
  write();
  console.error(summary.errors[0]);
  process.exit(1);
}
if (projects.length === 0) {
  summary.errors.push(`No Aiken project (aiken.toml) found${languages.length ? `; the repository uses ${languages.join(", ")}, which Sentinel does not analyse yet` : ""}.`);
  write();
  console.error(summary.errors[0]);
  process.exit(1);
}

const engine = await engineFromName(engineName);
console.log(`Engine: ${engine.name}, model ${model ?? "default"}`);

const queue: { project: string; file: string }[] = [];
for (const [i, p] of projects.entries()) {
  console.log(`Building ${p.dir} ...`);
  const build = await buildProject(join(dir, p.dir));
  summary.projects[i]!.build = { ok: build.ok, output: build.output.slice(-3000) };
  const fetched = existsSync(join(dir, p.dir, "build/packages"));
  summary.projects[i]!.build!.dependenciesFetched = fetched;
  if (!build.ok) {
    console.log(`  build failed with the local Aiken${fetched ? "; dependencies were fetched, so imports resolve" : " before fetching dependencies: imports from them will be missing"}`);
  }
  for (const file of p.validators) queue.push({ project: p.dir, file });
}
for (const q of queue.slice(max)) summary.skipped.push(`${q.file}: over --max ${max}`);

const todo = queue.slice(0, max);
for (let i = 0; i < todo.length; i += 3) {
  const done = await Promise.all(
    todo.slice(i, i + 3).map(async ({ project, file }) => {
      try {
        const r = await research({ engine, root: dir, validatorFile: file, project, model, blind: false, maxFiles: 16 });
        console.log(`  ${file}: ${r.hypotheses.length} hypotheses${r.dropped.length ? `, ${r.dropped.length} dropped` : ""}`);
        return r;
      } catch (error) {
        summary.errors.push(`${file}: ${(error as Error).message}`);
        console.error(`  ${file}: ${(error as Error).message}`);
        return undefined;
      }
    }),
  );
  summary.research.push(...done.filter((r): r is Research => r !== undefined));
}

write();
for (const r of summary.research) {
  writeFileSync(join(OUT, "research", `${r.validatorFile.replace(/[/.]/g, "_")}.json`), JSON.stringify(r, null, 2) + "\n");
}
const total = summary.research.reduce((n, r) => n + r.hypotheses.length, 0);
console.log(`\n${total} hypotheses in ${summary.research.length} validators. Not executed.`);
console.log(`Wrote reports/sentinel/external/${slug}/report.md`);
