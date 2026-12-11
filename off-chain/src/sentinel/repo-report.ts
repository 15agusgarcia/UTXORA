// The report of an external repository's research (Option A, step 1):
// hypotheses with verified locations, linked to the analysed commit, and
// marked as not executed.

import type { License, Project } from "./external.js";
import { CATEGORY_NAMES } from "./model.js";
import type { Research } from "./researcher.js";

export type RepoSummary = {
  schema: "sentinel-repo/1";
  url: string;
  repository: string;
  ref?: string;
  path?: string;
  commit: string;
  analyzedAt: string;
  license: License;
  languages: string[];
  projects: (Project & { build?: { ok: boolean; output: string; dependenciesFetched?: boolean } })[];
  research: Research[];
  skipped: string[];
  errors: string[];
};

const code = (s: string) => `\`${s}\``;

export function renderRepoReport(s: RepoSummary): string {
  const link = (file: string, a: number, b: number) =>
    `https://github.com/${s.repository}/blob/${s.commit}/${file}#L${a}${b !== a ? `-L${b}` : ""}`;
  const total = s.research.reduce((n, r) => n + r.hypotheses.length, 0);
  const out = [
    `# Sentinel research: ${s.repository}`,
    "",
    `- Repository: ${s.url}`,
    `- Commit: ${code(s.commit)}${s.ref ? ` (${s.ref})` : ""}${s.path ? `, path ${code(s.path)}` : ""}`,
    `- Analysed: ${s.analyzedAt}`,
    `- License: ${s.license.id ?? s.license.kind}${s.license.source ? ` (from ${code(s.license.source)})` : ""}`,
    `- Languages found: ${s.languages.join(", ") || "none recognised"}`,
    ...(s.research[0] ? [`- Researcher: ${s.research[0].engine}, ${s.research[0].model}`] : []),
    "",
    "**These are hypotheses, not findings.** The Researcher read the code and pointed at lines it suspects; every " +
      "location was checked against the file. Nothing was executed: no attack was built or run, so nothing here is " +
      "Confirmed. Each hypothesis needs an executed attack, or a human review, before it means anything.",
    "",
    "## Summary",
    "",
    "| Validator | Hypotheses | Categories |",
    "|-----------|-----------:|------------|",
    ...s.research.map((r) => {
      const cats = [...new Set(r.hypotheses.map((h) => CATEGORY_NAMES[h.category]))].join(", ") || "none";
      return `| ${code(r.validatorFile)} | ${r.hypotheses.length} | ${cats} |`;
    }),
    "",
    `${total} hypotheses in ${s.research.length} validators.`,
    "",
    "## Projects",
    "",
    ...s.projects.flatMap((p) => [
      `- ${code(p.dir)}${p.name ? ` (${p.name})` : ""}: ${p.validators.length} validators; build ${p.build ? (p.build.ok ? "ok" : p.build.dependenciesFetched ? "failed with the local Aiken, dependencies fetched (imports resolve)" : "failed before fetching dependencies (their modules were not read)") : "not run"}`,
    ]),
    "",
  ];
  if (s.errors.length || s.skipped.length) {
    out.push("## Not completed", "", ...s.errors.map((e) => `- ${e}`), ...s.skipped.map((e) => `- skipped ${e}`), "");
  }
  for (const r of s.research) {
    out.push(`## ${code(r.validatorFile)}`, "");
    if (r.hypotheses.length === 0) out.push("No hypothesis.", "");
    for (const h of r.hypotheses) {
      const l = h.location;
      out.push(
        `### ${CATEGORY_NAMES[h.category]} (confidence ${h.confidence ?? "n/a"})`,
        "",
        `[${l.file}:${l.startLine}-${l.endLine}](${link(l.file, l.startLine, l.endLine)}) · not executed`,
        "",
        "```aiken",
        l.excerpt,
        "```",
        "",
        h.explanation,
        "",
        ...(h.conditions.length ? ["Conditions:", "", ...h.conditions.map((c) => `- ${c}`), ""] : []),
      );
    }
    if (r.notes) out.push(`Researcher's notes: ${r.notes}`, "");
    if (r.dropped.length) out.push(`${r.dropped.length} hypotheses dropped because their quoted lines were not in the file.`, "");
  }
  return out.join("\n");
}
