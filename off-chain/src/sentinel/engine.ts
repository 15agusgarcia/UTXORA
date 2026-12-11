// How the agents reach Claude: one structured-output request, through the
// Claude API or through `claude -p` on the user's Claude Code sign-in. Both
// validate the answer against the agent's zod schema. See spec/sentinel.md.

import { execFile } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type Anthropic from "@anthropic-ai/sdk";
import { betaZodOutputFormat } from "@anthropic-ai/sdk/helpers/beta/zod";
import { z } from "zod";

export const DEFAULT_MODEL = "claude-opus-5-5";

/** The part of the Anthropic client the agents use (a fake one in tests). */
export type ApiClient = Pick<Anthropic, "beta">;

export type EngineRequest<T> = { system: string; user: string; schema: z.ZodType<T>; model?: string };
export type EngineAnswer<T> = {
  model: string;
  stopReason: string | null;
  /** Undefined when the model gave no valid output; `refusal` says if it declined. */
  output?: T;
  refusal?: string;
  usage?: unknown;
};
export type Engine = { name: string; ask<T>(request: EngineRequest<T>): Promise<EngineAnswer<T>> };

/** The Claude API, billed to a Console organization. */
export function apiEngine(client: ApiClient): Engine {
  return {
    name: "Claude API",
    async ask({ system, user, schema, model = DEFAULT_MODEL }) {
      const response = await client.beta.messages.parse({
        model,
        max_tokens: 16000,
        // A security request can be declined by a safety classifier; retry it
        // on the model Anthropic recommends for that category.
        betas: ["server-side-fallback-2026-07-01"],
        fallbacks: "default",
        output_config: { effort: "high", format: betaZodOutputFormat(schema as z.ZodType) },
        system,
        messages: [{ role: "user", content: user }],
      });
      const parsed = schema.safeParse(response.parsed_output);
      return {
        model: response.model,
        stopReason: response.stop_reason,
        output: parsed.success ? parsed.data : undefined,
        refusal: response.stop_reason === "refusal" ? JSON.stringify(response.stop_details ?? null) : undefined,
        usage: response.usage,
      };
    },
  };
}

/** The schema as plain JSON Schema (Claude Code rejects zod's `$schema` URI). */
export function plainJsonSchema(schema: z.ZodType): object {
  const { $schema: _, ...rest } = z.toJSONSchema(schema) as Record<string, unknown>;
  return rest;
}

/** What runs `claude -p` (a fake one in tests). */
export type RunClaude = (args: string[], stdin: string) => Promise<string>;

export const runClaude: RunClaude = (args, stdin) =>
  new Promise((resolve, reject) => {
    // An empty directory, so no project CLAUDE.md or memory joins the prompt.
    const cwd = mkdtempSync(join(tmpdir(), "sentinel-agent-"));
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
/**
 * Where a declined request is retried, as the API's server-side fallback does
 * (`fallbacks: "default"` sends cyber-category declines to these models).
 */
export const REFUSAL_FALLBACK: Record<string, string> = {
  "claude-sonnet-5-5": "claude-sonnet-5",
  "claude-opus-5-5": "claude-opus-4-8",
  "claude-fable-5-2": "claude-opus-4-8",
};

export function claudeCodeEngine(run: RunClaude = runClaude): Engine {
  const once = askClaudeCode(run);
  return {
    name: "Claude Code (subscription)",
    async ask(request) {
      const model = request.model ?? DEFAULT_MODEL;
      const first = await once({ ...request, model });
      const fallback = REFUSAL_FALLBACK[model];
      if (first.refusal === undefined || !fallback) return first;
      const second = await once({ ...request, model: fallback });
      return { ...second, usage: { declinedBy: model, declined: first.refusal, ...(second.usage as object) } };
    },
  };
}

function askClaudeCode(run: RunClaude) {
  return {
    async ask<T>({ system, user, schema, model = DEFAULT_MODEL }: EngineRequest<T>): Promise<EngineAnswer<T>> {
      const stdout = await run(
        [
          "-p",
          "--model", model,
          "--output-format", "json",
          "--tools", "",
          "--system-prompt", system,
          "--json-schema", JSON.stringify(plainJsonSchema(schema as z.ZodType)),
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
      const parsed = schema.safeParse(answer.structured_output);
      return {
        model: Object.keys(answer.modelUsage ?? {})[0] ?? model,
        stopReason: answer.stop_reason ?? null,
        output: !answer.is_error && parsed.success ? parsed.data : undefined,
        refusal:
          answer.stop_reason === "refusal" || (answer.is_error && /safeguards flagged|usage policy/i.test(answer.result ?? ""))
            ? (answer.result ?? "declined").split("\n")[0]
            : undefined,
        usage: { ...(answer.usage as object), equivalentApiCostUsd: answer.total_cost_usd },
      };
    },
  }.ask;
}

/** `--engine api|claude-code`: api when ANTHROPIC_API_KEY is set, else claude-code. */
export async function engineFromName(name: string | undefined): Promise<Engine> {
  const chosen = name ?? (process.env.ANTHROPIC_API_KEY ? "api" : "claude-code");
  if (chosen === "claude-code") return claudeCodeEngine();
  if (chosen !== "api") throw new Error(`unknown engine "${chosen}": use api or claude-code`);
  const { default: Anthropic } = await import("@anthropic-ai/sdk");
  return apiEngine(new Anthropic());
}
