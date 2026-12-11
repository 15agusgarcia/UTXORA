// Agent 5, Remediation & Regression: proposes a fix for a validator's
// Confirmed vulnerabilities and checks it.
//
// The fix is a reviewable suggestion, never applied to the repository: the
// edits go to an isolated copy of on-chain/, which is built and tested there.
// Edits are line ranges with a verbatim quote, checked like the Researcher's
// locations. Regression (`regressionTests`) is deterministic: an Aiken test
// that passed before and fails after is a regression unless the proposal
// named it beforehand as a test that encoded the flaw. The attack plans are
// re-run against the patched code by the caller (remediate-cli.ts).

import { execFile } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

import { z } from "zod";

import type { AttackPlan } from "./attack-plan.js";
import { DEFAULT_MODEL, type Engine } from "./engine.js";
import type { Hypothesis } from "./model.js";
import { collectSources, render, type SourceFile } from "./researcher.js";

const run = promisify(execFile);

export const ProposalOutput = z.object({
  cause: z.string().describe("Why the validator is vulnerable, in two to four sentences."),
  edits: z
    .array(
      z.object({
        file: z.string().describe("Path exactly as in its <file path> tag."),
        startLine: z.number().int(),
        endLine: z.number().int(),
        quote: z.string().describe("One line of the replaced span, verbatim, without its number."),
        replacement: z.string().describe("The new text for lines startLine..endLine (may be several lines)."),
      }),
    )
    .min(1),
  recommendations: z.array(z.string()).describe("What to add or change, and how to implement it, for a human reviewer."),
  expectedTestChanges: z
    .array(z.object({ test: z.string(), reason: z.string() }))
    .describe("Existing tests that encode the vulnerable behaviour and should fail once it is fixed."),
  assessments: z
    .array(
      z.object({
        id: z.string().describe("The vulnerability's id, as given."),
        severity: z.object({ level: z.enum(["critical", "high", "medium", "low"]), justification: z.string() }),
        impact: z.object({ property: z.string(), assetsAtRisk: z.string(), consequences: z.string() }),
      }),
    )
    .describe("One per confirmed vulnerability, for the security report."),
});
export type Proposal = z.infer<typeof ProposalOutput>;

export const SYSTEM_PROMPT = `You are the Remediation agent of Sentinel, a security tool that tests Cardano smart contracts written in Aiken (stdlib v2, Plutus V3). Attacks against a spending validator were executed on a devnet and confirmed. You propose the smallest correct fix. A human reviews it; nothing is deployed automatically.

You receive the confirmed vulnerabilities (hypothesis and the attack plan that succeeded), the validator's source and the modules it imports, and the names of the tests in the validator's file.

How to answer:
- Fix every confirmed vulnerability, at its root: tie each check to the input being validated (own_ref), compare continuing datums and values, authenticate UTxOs by a token, count script inputs, and so on. Do not just block the specific transaction of the plan.
- Keep honest use working: the same honest transactions that worked before must still be accepted, unless the fix cannot exist without a change to how honest users build transactions. In that case say so plainly in recommendations.
- Keep the validator's name, parameters, datum and redeemer types, so off-chain code still binds to it, unless the fix requires a change; then say so.
- Edits replace whole lines: file, startLine, endLine (inclusive), a verbatim quote of one line in that span, and the replacement text. Edits must not overlap. To add a helper function, replace a line with that line plus the new code. Only the validator's file and the project's own modules (not build/packages) can be edited.
- Use only functions that exist in the imported modules or in the Aiken standard library (aiken/collection/list, aiken/collection/dict, cardano/assets, cardano/transaction, cardano/address, ...), with their real signatures. The code must compile.
- assessments: for each confirmed vulnerability (by its id), a severity (critical: anyone can take funds they do not own; high: funds at risk under realistic conditions; medium: a protocol rule such as a pause is bypassed without direct theft; low: limited effect) with a one-sentence justification, and its impact: the property violated, the assets at risk and the consequences for the protocol.
- expectedTestChanges: tests in the validator's file that assert the vulnerable behaviour (an attack succeeding) and will fail after the fix. Name only those.`;

export type Workspace = { dir: string; dispose(): void };

/** An isolated copy of on-chain/ (with its fetched packages), for building a patch. */
export function workspace(root: string): Workspace {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-remediation-"));
  cpSync(join(root, "on-chain"), join(dir, "on-chain"), {
    recursive: true,
    filter: (src) => !/on-chain\/build\/(?!packages)/.test(src) && !src.endsWith("plutus.json"),
  });
  return { dir, dispose: () => rmSync(dir, { recursive: true, force: true }) };
}

export async function aikenBuild(onChain: string): Promise<{ ok: boolean; output: string }> {
  try {
    const { stdout, stderr } = await run("aiken", ["build"], { cwd: onChain, maxBuffer: 16 * 1024 * 1024 });
    return { ok: true, output: `${stdout}${stderr}` };
  } catch (error) {
    const e = error as { stdout?: string; stderr?: string; message: string };
    return { ok: false, output: `${e.stdout ?? ""}${e.stderr ?? e.message}` };
  }
}

/** Every test's status, by "module/test". */
export async function aikenCheck(onChain: string): Promise<Record<string, string>> {
  let stdout: string;
  try {
    ({ stdout } = await run("aiken", ["check"], { cwd: onChain, maxBuffer: 64 * 1024 * 1024 }));
  } catch (error) {
    // A failing test makes aiken exit non-zero; its report is still on stdout.
    stdout = (error as { stdout?: string }).stdout ?? "";
  }
  const start = stdout.indexOf("{");
  if (start < 0) throw new Error("aiken check printed no report");
  const report = JSON.parse(stdout.slice(start)) as { modules: { name: string; tests: { title: string; status: string }[] }[] };
  return Object.fromEntries(report.modules.flatMap((m) => m.tests.map((t) => [`${m.name}/${t.title}`, t.status])));
}

const normalize = (s: string) => s.replace(/\s+/g, " ").trim();

/** Apply edits to the original files; the new contents, or the problems. */
export function applyEdits(files: SourceFile[], edits: Proposal["edits"]): { contents: Map<string, string>; problems: string[] } {
  const problems: string[] = [];
  const byFile = new Map<SourceFile, Proposal["edits"]>();
  for (const e of edits) {
    const file = files.find((f) => f.shownPath === e.file);
    if (!file) {
      problems.push(`unknown file "${e.file}"`);
      continue;
    }
    if (file.path.includes("/build/packages/")) {
      problems.push(`${e.file} is a package module; only the project's files can be edited`);
      continue;
    }
    if (e.startLine < 1 || e.endLine < e.startLine || e.endLine > file.original.length) {
      problems.push(`${e.file}: lines ${e.startLine}-${e.endLine} are outside the file`);
      continue;
    }
    const quote = normalize(e.quote.replace(/^\s*\d+\s*\|\s?/, ""));
    const span = file.shown.filter((l) => l.line >= e.startLine && l.line <= e.endLine);
    if (!quote || !span.some((l) => normalize(l.text).includes(quote))) {
      problems.push(`${e.file}:${e.startLine}-${e.endLine}: quote "${e.quote}" not found in those lines`);
      continue;
    }
    byFile.set(file, [...(byFile.get(file) ?? []), e]);
  }
  const contents = new Map<string, string>();
  for (const [file, list] of byFile) {
    const sorted = [...list].sort((a, b) => a.startLine - b.startLine);
    for (let i = 1; i < sorted.length; i++) {
      if (sorted[i]!.startLine <= sorted[i - 1]!.endLine) problems.push(`${file.shownPath}: edits at ${sorted[i - 1]!.startLine} and ${sorted[i]!.startLine} overlap`);
    }
    // Blind mode shows the validator as `validator target`; put its real name back.
    const realName = /^validator\s+(\w+)/m.exec(file.original.join("\n"))?.[1];
    const unblind = (text: string) => (realName ? text.replace(/^(\s*)validator\s+target\b/gm, `$1validator ${realName}`) : text);
    const lines = [...file.original];
    // Bottom-up, so earlier line numbers stay valid.
    for (const e of [...sorted].reverse()) lines.splice(e.startLine - 1, e.endLine - e.startLine + 1, ...unblind(e.replacement).replace(/\n$/, "").split("\n"));
    contents.set(file.path, lines.join("\n"));
  }
  return { contents, problems };
}

/** Tests that passed before and do not pass after, minus the declared ones. */
export function regressionTests(before: Record<string, string>, after: Record<string, string>, expected: Proposal["expectedTestChanges"]): {
  regressions: string[];
  expectedChanges: string[];
  unexpectedlyStillPassing: string[];
} {
  const declared = (id: string) => expected.some((e) => id === e.test || id.endsWith(`/${e.test}`));
  const flipped = Object.keys(before).filter((id) => before[id] === "pass" && after[id] !== "pass");
  return {
    regressions: flipped.filter((id) => !declared(id)),
    expectedChanges: flipped.filter(declared),
    unexpectedlyStillPassing: expected.map((e) => e.test).filter((t) => Object.keys(after).some((id) => (id === t || id.endsWith(`/${t}`)) && after[id] === "pass")),
  };
}

export type Outcome = "fixed" | "still vulnerable" | "now vulnerable" | "honest use broken" | "rejected" | "unclear";

/** What re-running one plan against a patch says, given its verdict before. */
export function classifyOutcome(before: string, patched: { verdict: string; observed: string }[]): Outcome {
  if (patched.some((p) => p.verdict === "Execution Error" && p.observed.startsWith("setup or control failed"))) return "honest use broken";
  if (patched.some((p) => p.verdict === "Confirmed")) return before === "Confirmed" ? "still vulnerable" : "now vulnerable";
  if (patched.length > 0 && patched.every((p) => p.verdict === "Rejected")) return before === "Confirmed" ? "fixed" : "rejected";
  return "unclear";
}

export async function unifiedDiff(a: string, b: string, label: string): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-diff-"));
  try {
    writeFileSync(join(dir, "a"), a);
    writeFileSync(join(dir, "b"), b);
    try {
      await run("diff", ["-u", "--label", `a/${label}`, "--label", `b/${label}`, join(dir, "a"), join(dir, "b")]);
      return "";
    } catch (error) {
      return (error as { stdout?: string }).stdout ?? "";
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export type Remediation = {
  schema: "sentinel-remediation/1";
  validator: string;
  validatorFile: string;
  engine: string;
  model: string;
  generatedAt: string;
  findings: string[];
  proposal: Proposal;
  attempts: { problems: string[]; buildOutput?: string }[];
  /** Unified diff of every edited file; never applied to the repository. */
  diff: string;
  built: boolean;
  /** Compiled code of the patched validator (blueprint title), when it built. */
  compiledCode?: string;
  tests?: ReturnType<typeof regressionTests> & { before: number; after: number };
  usage: unknown[];
};

export async function remediate(input: {
  engine: Engine;
  root: string;
  validatorFile: string;
  /** Blueprint title of the validator's spend handler. */
  title: string;
  blind: boolean;
  findings: { hypothesis: Hypothesis; plan: AttackPlan }[];
  model?: string;
}): Promise<Remediation> {
  const { engine, root, validatorFile, blind } = input;
  const files = collectSources(root, validatorFile, blind);
  const original = readFileSync(join(root, validatorFile), "utf-8");
  const testNames = [...original.matchAll(/^test\s+(\w+)/gm)].map((m) => m[1]);
  const shown = (path: string) => files.find((f) => f.path === path)?.shownPath ?? path;
  const findings = input.findings.map(({ hypothesis: h, plan }) => ({
    id: h.id,
    category: h.category,
    location: { ...h.location, file: shown(h.location.file) },
    explanation: h.explanation,
    confirmedBy: { title: plan.title, property: plan.property, setup: plan.setup, attack: plan.attack },
  }));
  const prompt =
    `Confirmed vulnerabilities:\n${JSON.stringify(findings, null, 2)}\n\n` +
    `Tests in ${files[0]!.shownPath}: ${testNames.join(", ") || "none"}\n\n` +
    `The validator is ${files[0]!.shownPath}; the other files are modules it imports.\n\n${files.map(render).join("\n\n")}`;

  const ws = workspace(root);
  const onChain = join(ws.dir, "on-chain");
  try {
    const before = await aikenCheck(onChain);
    const attempts: Remediation["attempts"] = [];
    const usage: unknown[] = [];
    let proposal: Proposal | undefined;
    let model = input.model ?? DEFAULT_MODEL;
    let contents = new Map<string, string>();
    let built = false;
    let feedback = "";

    for (let attempt = 0; attempt < 2 && !built; attempt++) {
      const answer = await engine.ask({ schema: ProposalOutput, system: SYSTEM_PROMPT, user: prompt + feedback, model: input.model ?? DEFAULT_MODEL });
      usage.push(answer.usage);
      if (answer.refusal !== undefined || !answer.output) {
        const why = answer.refusal !== undefined ? `declined: ${answer.refusal}` : `no structured output (stop reason ${answer.stopReason})`;
        throw new Error(`Remediation returned no proposal for ${validatorFile}: ${why}`);
      }
      proposal = answer.output;
      model = answer.model;
      const applied = applyEdits(files, proposal.edits);
      contents = applied.contents;
      if (applied.problems.length) {
        attempts.push({ problems: applied.problems });
        feedback = `\n\nYour previous proposal could not be applied:\n- ${applied.problems.join("\n- ")}\n\nPrevious proposal:\n${JSON.stringify(proposal, null, 2)}\n\nWrite a corrected proposal.`;
        continue;
      }
      // Start from the originals each attempt, then write this attempt's files.
      for (const f of files) writeFileSync(join(ws.dir, f.path), f.original.join("\n"));
      for (const [path, text] of contents) writeFileSync(join(ws.dir, path), text);
      const build = await aikenBuild(onChain);
      attempts.push({ problems: build.ok ? [] : ["does not compile"], buildOutput: build.output.slice(-4000) });
      built = build.ok;
      if (!built) {
        feedback = `\n\nYour previous proposal does not compile:\n${build.output.slice(-4000)}\n\nPrevious proposal:\n${JSON.stringify(proposal, null, 2)}\n\nWrite a corrected proposal.`;
      }
    }

    let diff = "";
    for (const [path, text] of contents) {
      const old = files.find((f) => f.path === path)!.original.join("\n");
      diff += await unifiedDiff(old, text, path);
    }
    const result: Remediation = {
      schema: "sentinel-remediation/1",
      validator: validatorFile.replace(/^.*validators\//, "").replace(/\.ak$/, ""),
      validatorFile,
      engine: engine.name,
      model,
      generatedAt: new Date().toISOString(),
      findings: input.findings.map((f) => f.hypothesis.id),
      proposal: proposal!,
      attempts,
      diff,
      built,
      usage,
    };
    if (built) {
      const blueprint = JSON.parse(readFileSync(join(onChain, "plutus.json"), "utf-8")) as { validators: { title: string; compiledCode: string }[] };
      result.compiledCode = blueprint.validators.find((v) => v.title === input.title)?.compiledCode;
      const after = await aikenCheck(onChain);
      result.tests = { ...regressionTests(before, after, proposal!.expectedTestChanges), before: Object.keys(before).length, after: Object.keys(after).length };
    }
    return result;
  } finally {
    ws.dispose();
  }
}
