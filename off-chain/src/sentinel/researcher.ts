// Agent 1, the Vulnerability Researcher: reads an Aiken validator and the
// modules it imports, and proposes Hypotheses (./model.ts) in the four
// classes Sentinel investigates. A hypothesis is never a finding: only an
// executed attack can confirm it (spec/sentinel.md).
//
// Grounding: the model must quote the exact text of a line it points at. Each
// quote is checked against the file; a hypothesis whose quote is not there is
// dropped, with the reason kept, so a location can never be invented.
//
// Blind mode strips comments and tests and renames the validator, so measuring
// the agent on the lab validators does not hand it the answer (`FLAW:` notes,
// test names like `attack_rewrites_the_owner`).

import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";

import type Anthropic from "@anthropic-ai/sdk";
import { betaZodOutputFormat } from "@anthropic-ai/sdk/helpers/beta/zod";
import { z } from "zod";

import { CATEGORY_NAMES, type Category, type Hypothesis } from "./model.js";

export const RESEARCHER_MODEL = "claude-opus-5-5";

// ------------------------------- Sources -------------------------------------

/** One file as the agent sees it: its kept lines, by their real line number. */
export type SourceFile = {
  /** Repo-relative path. */
  path: string;
  /** The path the model sees (in blind mode the validator is `validators/target.ak`). */
  shownPath: string;
  sha256: string;
  /** Original lines, 1-based index = line number. */
  original: string[];
  /** Line numbers kept, with the text shown to the model. */
  shown: { line: number; text: string }[];
};

const STDLIB = /^(aiken|cardano)\//;
/** Test fixtures name the actors and attacks; a blind run must not see them. */
const TEST_MODULE = /(^|\/)(fixtures|tests?)(\/|$)/;

type Block = { kind: "use" | "fn" | "test" | "validator" | "other"; name: string; lines: number[] };

/** Split a module into top-level blocks (a block ends at a `}` in column 0). */
function blocks(lines: string[]): Block[] {
  const out: Block[] = [];
  let current: Block | undefined;
  lines.forEach((raw, i) => {
    if (!current && raw.trim() !== "" && !/^\s/.test(raw)) {
      const m = raw.match(/^(?:pub\s+)?(use|fn|test|validator)\s+([\w/]+)/);
      current = { kind: (m?.[1] as Block["kind"]) ?? "other", name: m?.[2] ?? "", lines: [] };
    }
    if (!current) return;
    current.lines.push(i);
    const first = current.lines.length === 1;
    const done =
      current.kind === "use"
        ? (first && !raw.includes("{")) || raw.includes("}")
        : first
          ? !/[{(=,]\s*$/.test(raw) // a one-line definition
          : /^}/.test(raw);
    if (done) {
      out.push(current);
      current = undefined;
    }
  });
  if (current) out.push(current);
  return out;
}

/**
 * The lines shown to the model. Blind mode drops comments, `test` blocks, the
 * functions only tests use and the imports nothing kept uses, and renames
 * `validator <name>` to `validator target`.
 */
export function sanitize(lines: string[], blind: boolean, entry = true): { line: number; text: string }[] {
  if (!blind) return lines.map((text, i) => ({ line: i + 1, text }));
  const stripped = lines.map((raw) => (/^\s*\/\//.test(raw) ? "" : raw.replace(/\s*\/\/.*$/, "")));
  const all = blocks(stripped);
  const code = (b: Block) => b.lines.map((i) => stripped[i]).join("\n");
  // In the validator's file keep validators and type definitions, then the
  // functions they call; in an imported module keep everything but tests.
  const kept = new Set(
    all.filter((b) => b.kind === "validator" || b.kind === "other" || (!entry && b.kind === "fn")),
  );
  for (let grew = true; grew; ) {
    grew = false;
    const text = [...kept].map(code).join("\n");
    for (const b of all) {
      if (b.kind === "fn" && !kept.has(b) && new RegExp(`\\b${b.name}\\s*\\(`).test(text)) {
        kept.add(b);
        grew = true;
      }
    }
  }
  const text = [...kept].map(code).join("\n");
  for (const b of all) {
    if (b.kind !== "use" || TEST_MODULE.test(b.name)) continue;
    const body = code(b);
    const names = body.includes("{") ? body.slice(body.indexOf("{") + 1, body.lastIndexOf("}")).split(",") : [b.name.split("/").pop()!];
    if (names.some((n) => n.trim() && new RegExp(`\\b${n.trim()}\\b`).test(text))) kept.add(b);
  }
  const shown: { line: number; text: string }[] = [];
  for (const i of [...kept].flatMap((b) => b.lines).sort((a, b) => a - b)) {
    if (stripped[i]!.trim() === "") continue;
    shown.push({ line: i + 1, text: stripped[i]!.replace(/^validator\s+\w+/, "validator target") });
  }
  return shown;
}

/** Where a `use a/b/c` module lives: the project's lib, then the packages. */
function moduleFile(onChain: string, module: string): string | undefined {
  const candidates = [join(onChain, "lib", `${module}.ak`)];
  const packages = join(onChain, "build/packages");
  if (existsSync(packages)) {
    for (const pkg of readdirSync(packages)) candidates.push(join(packages, pkg, "lib", `${module}.ak`));
  }
  return candidates.find((c) => existsSync(c));
}

/**
 * The validator and every project or package module it imports, transitively
 * (the Aiken standard library is left out: the model knows it).
 */
export function collectSources(root: string, validatorPath: string, blind: boolean, maxFiles = 12): SourceFile[] {
  const onChain = join(root, "on-chain");
  const seen = new Set<string>();
  const files: SourceFile[] = [];
  const queue = [join(root, validatorPath)];
  while (queue.length > 0 && files.length < maxFiles) {
    const file = queue.shift()!;
    if (seen.has(file)) continue;
    seen.add(file);
    const content = readFileSync(file, "utf-8");
    const original = content.split("\n");
    const shown = sanitize(original, blind, files.length === 0);
    const path = relative(root, file);
    files.push({
      path,
      shownPath: blind && files.length === 0 ? "validators/target.ak" : path,
      sha256: createHash("sha256").update(content).digest("hex"),
      original,
      shown,
    });
    // Imports still used once tests are gone (in blind mode, test-only ones go).
    const code = shown.map((l) => l.text).join("\n");
    for (const [, module] of code.matchAll(/^use\s+([\w/]+)/gm)) {
      if (STDLIB.test(module!) || (blind && TEST_MODULE.test(module!))) continue;
      const path = moduleFile(onChain, module!);
      if (path) queue.push(path);
    }
  }
  return files;
}

function render(file: SourceFile): string {
  const width = String(file.original.length).length;
  const body = file.shown.map((l) => `${String(l.line).padStart(width)} | ${l.text}`).join("\n");
  return `<file path="${file.shownPath}">\n${body}\n</file>`;
}

// ------------------------------- The agent -----------------------------------

const CATEGORIES = Object.keys(CATEGORY_NAMES) as [Category, ...Category[]];

const ResearchOutput = z.object({
  hypotheses: z.array(
    z.object({
      category: z.enum(CATEGORIES),
      file: z.string().describe("Path of the file, exactly as in its <file path> tag."),
      startLine: z.number().int(),
      endLine: z.number().int(),
      quote: z.string().describe("The most relevant line in that span, copied verbatim without its number."),
      explanation: z.string(),
      conditions: z.array(z.string()),
      confidence: z.enum(["low", "medium", "high"]),
    }),
  ),
  notes: z.string().describe("Anything checked and found sound, briefly."),
});

export type RawHypothesis = z.infer<typeof ResearchOutput>["hypotheses"][number];

export const SYSTEM_PROMPT = `You are the Vulnerability Researcher of Sentinel, a security tool that tests Cardano smart contracts written in Aiken (eUTxO model). You read validator code and propose hypotheses that later stages turn into attack transactions and execute on a test network. A hypothesis is not a finding: only an executed transaction that breaks a security property confirms one, so never state that something is confirmed or exploitable for certain.

Investigate exactly four classes:

1. datum-hijacking: the validator does not protect the relationship between the protocol's expected state and the datum a transaction uses. Look for continuing outputs whose datum is not compared with the spent one, critical fields (owners, beneficiaries, amounts, deadlines) that a transaction can rewrite, and state transitions that are not restricted to the allowed ones.
2. missing-utxo-auth: the validator does not check that a UTxO it relies on (a state, config or oracle UTxO, often a reference input) belongs to the protocol. Look for inputs or reference inputs trusted by the shape of their datum or by position instead of by an identifying token or address.
3. double-satisfaction: one output can satisfy the conditions of several inputs in the same transaction. Look for checks of the form "some output pays X" that do not tie the output to the input being validated, when several inputs of this script (or of different scripts) can be spent together.
4. unchecked-inputs: the validator does not check relevant properties of the transaction's inputs. Look for rules evaluated on an input other than the one being spent (own_ref), inputs that are not counted or restricted, and values or assets that are not verified.

Facts about the eUTxO model to apply:
- A spending validator runs once per script input it guards, and every run sees the whole transaction: all inputs, reference inputs and outputs.
- The transaction builder, possibly an attacker, chooses every input, reference input and output, their order (inputs are sorted by output reference) and any datum on new outputs.
- Anyone can create a UTxO with any datum at any address, including a script address; only minting policies make tokens hard to forge.

How to answer:
- Report a hypothesis only when the code gives a concrete reason. If a class is handled correctly, do not report it and say so in notes. An empty list is a valid answer.
- Point at the lines where the missing or wrong check is (or should be): file, startLine, endLine, and quote one line of that span verbatim, without its line number. Quotes are verified against the file; a quote that does not match exactly discards the hypothesis.
- explanation: what is missing or wrong, and what an attacker could do with it, in two to four sentences.
- conditions: what must hold for the attack to be attempted (actors, UTxOs, signatures).
- One hypothesis per distinct weakness; do not repeat one under several classes.`;

/** The part of the Anthropic client the Researcher uses (a fake one in tests). */
export type ResearchClient = Pick<Anthropic, "beta">;

/** One structured-output request, whichever way it reaches Claude. */
export type EngineRequest = { system: string; user: string; model?: string };
export type EngineAnswer = {
  model: string;
  stopReason: string | null;
  /** Undefined when the model gave no valid output; `refusal` says if it declined. */
  output?: z.infer<typeof ResearchOutput>;
  refusal?: string;
  usage?: unknown;
};
export type Engine = { name: string; ask(request: EngineRequest): Promise<EngineAnswer> };

/** The Claude API, billed to a Console organization. */
export function apiEngine(client: ResearchClient): Engine {
  return {
    name: "Claude API",
    async ask({ system, user, model = RESEARCHER_MODEL }) {
      const response = await client.beta.messages.parse({
        model,
        max_tokens: 16000,
        // A security request can be declined by a safety classifier; retry it
        // on the model Anthropic recommends for that category.
        betas: ["server-side-fallback-2026-07-01"],
        fallbacks: "default",
        output_config: { effort: "high", format: betaZodOutputFormat(ResearchOutput) },
        system,
        messages: [{ role: "user", content: user }],
      });
      return {
        model: response.model,
        stopReason: response.stop_reason,
        output: response.parsed_output ?? undefined,
        refusal: response.stop_reason === "refusal" ? JSON.stringify(response.stop_details ?? null) : undefined,
        usage: response.usage,
      };
    },
  };
}

/** The output schema as plain JSON Schema (Claude Code rejects zod's `$schema` URI). */
function outputJsonSchema(): object {
  const { $schema: _, ...schema } = z.toJSONSchema(ResearchOutput) as Record<string, unknown>;
  return schema;
}

/** What runs `claude -p` (a fake one in tests). */
export type RunClaude = (args: string[], stdin: string) => Promise<string>;

export const runClaude: RunClaude = (args, stdin) =>
  new Promise((resolve, reject) => {
    // An empty directory, so no project CLAUDE.md or memory joins the prompt.
    const cwd = mkdtempSync(join(tmpdir(), "sentinel-research-"));
    const child = execFile("claude", args, { cwd, maxBuffer: 32 * 1024 * 1024, timeout: 15 * 60_000 }, (error, stdout, stderr) => {
      rmSync(cwd, { recursive: true, force: true });
      if (error && !stdout) reject(new Error(`claude -p failed: ${stderr || error.message}`));
      else resolve(stdout);
    });
    child.stdin?.end(stdin);
  });

/**
 * Claude Code in print mode, on the user's own Claude Code sign-in: it uses
 * the plan's usage, not API billing. No tools, a replaced system prompt, and
 * the output checked by Claude Code against the same JSON Schema.
 */
export function claudeCodeEngine(run: RunClaude = runClaude): Engine {
  return {
    name: "Claude Code (subscription)",
    async ask({ system, user, model = RESEARCHER_MODEL }) {
      const stdout = await run(
        [
          "-p",
          "--model", model,
          "--output-format", "json",
          "--tools", "",
          "--system-prompt", system,
          "--json-schema", JSON.stringify(outputJsonSchema()),
        ],
        user,
      );
      const answer = JSON.parse(stdout) as {
        is_error?: boolean;
        result?: string;
        stop_reason?: string | null;
        structured_output?: unknown;
        modelUsage?: Record<string, unknown>;
        usage?: unknown;
        total_cost_usd?: number;
      };
      const parsed = ResearchOutput.safeParse(answer.structured_output);
      return {
        model: Object.keys(answer.modelUsage ?? {})[0] ?? model,
        stopReason: answer.stop_reason ?? null,
        output: !answer.is_error && parsed.success ? parsed.data : undefined,
        refusal: answer.stop_reason === "refusal" ? (answer.result ?? "declined") : undefined,
        usage: { ...(answer.usage as object), equivalentApiCostUsd: answer.total_cost_usd },
      };
    },
  };
}

export type Dropped = { reason: string; raw: RawHypothesis };

export type Research = {
  schema: "sentinel-research/1";
  validator: string;
  validatorFile: string;
  blind: boolean;
  engine: string;
  model: string;
  generatedAt: string;
  files: { path: string; sha256: string }[];
  hypotheses: Hypothesis[];
  dropped: Dropped[];
  notes: string;
  stopReason: string | null;
  usage?: unknown;
};

const normalize = (s: string) => s.replace(/\s+/g, " ").trim();

/** Check a raw hypothesis against the sources; a Hypothesis, or why it is dropped. */
export function ground(
  raw: RawHypothesis,
  files: SourceFile[],
  validator: string,
  n: number,
): Hypothesis | Dropped {
  const file = files.find((f) => f.shownPath === raw.file);
  if (!file) return { reason: `unknown file "${raw.file}"`, raw };
  const { startLine, endLine } = raw;
  if (startLine < 1 || endLine < startLine || endLine > file.original.length) {
    return { reason: `lines ${startLine}-${endLine} are outside ${raw.file}`, raw };
  }
  const quote = normalize(raw.quote.replace(/^\s*\d+\s*\|\s?/, ""));
  const inSpan = file.shown.filter((l) => l.line >= startLine && l.line <= endLine);
  if (!quote || !inSpan.some((l) => normalize(l.text).includes(quote))) {
    return { reason: `quote not found in ${raw.file}:${startLine}-${endLine}`, raw };
  }
  return {
    id: `${validator}/${raw.category}/${n}`,
    category: raw.category,
    validator,
    location: {
      file: file.path,
      startLine,
      endLine,
      excerpt: file.original.slice(startLine - 1, endLine).join("\n"),
    },
    explanation: raw.explanation,
    conditions: raw.conditions,
    origin: "researcher",
    confidence: raw.confidence,
  };
}

/** The blueprint-style name of a validator file: "vulnerable/datum_hijacking", "vesting". */
export function validatorName(path: string): string {
  return path.replace(/^.*validators\//, "").replace(/\.ak$/, "");
}

export async function research(input: {
  engine: Engine;
  root: string;
  validatorFile: string;
  blind?: boolean;
  model?: string;
}): Promise<Research> {
  const { engine, root, validatorFile } = input;
  const blind = input.blind ?? false;
  const validator = validatorName(validatorFile);
  const files = collectSources(root, validatorFile, blind);

  const answer = await engine.ask({
    system: SYSTEM_PROMPT,
    user: `Review the validator in ${files[0]!.shownPath}. The other files are modules it imports.\n\n${files.map(render).join("\n\n")}`,
    model: input.model,
  });

  const base = {
    schema: "sentinel-research/1" as const,
    validator,
    validatorFile,
    blind,
    engine: engine.name,
    model: answer.model,
    generatedAt: new Date().toISOString(),
    files: files.map(({ path, sha256 }) => ({ path, sha256 })),
    stopReason: answer.stopReason,
    usage: answer.usage,
  };
  // A refusal or a missing answer is an error, never "nothing found".
  if (answer.refusal !== undefined || !answer.output) {
    const why = answer.refusal !== undefined
      ? `declined: ${answer.refusal}`
      : `no structured output (stop reason ${answer.stopReason})`;
    throw new Error(`The Researcher returned no hypotheses for ${validator}: ${why}`);
  }
  const output = answer.output;

  const hypotheses: Hypothesis[] = [];
  const dropped: Dropped[] = [];
  output.hypotheses.forEach((raw, i) => {
    const result = ground(raw, files, validator, i + 1);
    if ("reason" in result) dropped.push(result);
    else hypotheses.push(result);
  });
  return { ...base, hypotheses, dropped, notes: output.notes };
}
