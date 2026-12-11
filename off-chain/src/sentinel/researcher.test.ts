// The Researcher without the API: what it shows the model, how it grounds the
// answer, and how the evaluation scores it. The model is replaced by a fake
// client that returns a fixed structured output.

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { CATALOG } from "./catalog.js";
import { locate } from "./report.js";
import { scoreCase, summarize } from "./research-eval.js";
import { apiEngine, type ApiClient as ResearchClient, claudeCodeEngine } from "./engine.js";
import { collectSources, ground, research, sanitize, type RawHypothesis } from "./researcher.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const DH = "on-chain/validators/vulnerable/datum_hijacking.ak";

function fakeClient(output: unknown, stop = "end_turn"): ResearchClient & { calls: unknown[] } {
  const calls: unknown[] = [];
  return {
    calls,
    beta: {
      messages: {
        parse: async (params: unknown) => {
          calls.push(params);
          return { model: "claude-opus-5-5", stop_reason: stop, stop_details: null, parsed_output: output, usage: {} };
        },
      },
    },
  } as never;
}

describe("sanitize (blind)", () => {
  const lines = [
    "use aiken/collection/list",
    "use sentinel/fixtures.{alice}",
    "",
    "// FLAW: the owner is not checked",
    "validator vault_with_flaw {",
    "  spend(d: Data, _r: Data, _o: OutputReference, tx: Transaction) {",
    "    list.has(tx.extra_signatories, owner_of(d)) // FIX: check it",
    "  }",
    "}",
    "",
    "fn owner_of(d: Data) -> ByteArray {",
    "  d",
    "}",
    "",
    "fn honest_tx() -> Transaction {",
    "  placeholder",
    "}",
    "",
    "test attack_steals_the_vault() {",
    "  vault_with_flaw.spend(alice, honest_tx())",
    "}",
  ];
  const shown = sanitize(lines, true);
  const text = shown.map((l) => l.text).join("\n");

  it("drops comments, tests, test-only helpers and fixtures", () => {
    expect(text).not.toMatch(/FLAW|FIX|attack|honest_tx|fixtures|alice/);
  });

  it("keeps the validator, renamed, and the functions it calls", () => {
    expect(text).toContain("validator target {");
    expect(text).toContain("fn owner_of(d: Data)");
    expect(text).toContain("use aiken/collection/list");
  });

  it("keeps each line's real number", () => {
    expect(shown.find((l) => l.text.startsWith("validator"))?.line).toBe(5);
  });

  it("shows everything when not blind", () => {
    expect(sanitize(lines, false)).toHaveLength(lines.length);
  });
});

describe("collectSources", () => {
  it("hides the lab's names in blind mode", () => {
    const files = collectSources(ROOT, DH, true);
    expect(files[0]!.shownPath).toBe("validators/target.ak");
    const all = files.flatMap((f) => [f.shownPath, ...f.shown.map((l) => l.text)]).join("\n");
    expect(all).not.toMatch(/FLAW|FIX|hijack|vulnerable|fixture|mallory|alice/i);
  });

  it("follows the imports into the packages", () => {
    const paths = collectSources(ROOT, "on-chain/validators/vesting.ak", false).map((f) => f.path);
    expect(paths).toContain("on-chain/lib/protocol_settings.ak");
    expect(paths.some((p) => p.endsWith("contracts_library/vesting/linear.ak"))).toBe(true);
  });
});

describe("ground", () => {
  const files = collectSources(ROOT, DH, true);
  const flaw = locate(ROOT, CATALOG.find((e) => e.id === "datum-hijacking")!.vulnerable.flaw);
  const raw = (over: Partial<RawHypothesis>): RawHypothesis => ({
    category: "datum-hijacking",
    file: "validators/target.ak",
    startLine: flaw.startLine,
    endLine: flaw.endLine,
    quote: "tx.outputs,",
    explanation: "e",
    conditions: [],
    confidence: "high",
    ...over,
  });

  it("accepts a quote that is in the span, and maps the file back", () => {
    const h = ground(raw({}), files, "vulnerable/datum_hijacking", 1);
    expect("reason" in h).toBe(false);
    if (!("reason" in h)) {
      expect(h.location.file).toBe(DH);
      expect(h.location.excerpt).toBe(flaw.excerpt);
      expect(h.origin).toBe("researcher");
    }
  });

  it("tolerates a line-number prefix and spacing in the quote", () => {
    expect("reason" in ground(raw({ quote: `${flaw.startLine + 2} |   tx.outputs,  ` }), files, "v", 1)).toBe(false);
  });

  it("drops a quote that is not in the span", () => {
    expect(ground(raw({ quote: "list.has(tx.extra_signatories, vault.owner) && true" }), files, "v", 1)).toMatchObject({
      reason: expect.stringContaining("quote not found"),
    });
  });

  it("drops a quote only present in a hidden comment", () => {
    expect(ground(raw({ quote: "FLAW: the continuing datum" }), files, "v", 1)).toMatchObject({
      reason: expect.stringContaining("quote not found"),
    });
  });

  it("drops an unknown file or out-of-range lines", () => {
    expect(ground(raw({ file: DH }), files, "v", 1)).toMatchObject({ reason: expect.stringContaining("unknown file") });
    expect(ground(raw({ startLine: 900, endLine: 901 }), files, "v", 1)).toMatchObject({
      reason: expect.stringContaining("outside"),
    });
  });
});

describe("research", () => {
  const flaw = locate(ROOT, CATALOG.find((e) => e.id === "datum-hijacking")!.vulnerable.flaw);
  const good = {
    category: "datum-hijacking",
    file: "validators/target.ak",
    startLine: flaw.startLine,
    endLine: flaw.endLine,
    quote: "tx.outputs,",
    explanation: "The continuing output's datum is not compared with the vault's.",
    conditions: ["a vault UTxO"],
    confidence: "high",
  };

  it("sends the sources with structured output and the refusal fallback", async () => {
    const client = fakeClient({ hypotheses: [good], notes: "" });
    const r = await research({ engine: apiEngine(client), root: ROOT, validatorFile: DH, blind: true });
    const params = client.calls[0] as Record<string, unknown> & { messages: { content: string }[] };
    expect(params.model).toBe("claude-opus-5-5");
    expect(params.fallbacks).toBe("default");
    expect(params.betas).toContain("server-side-fallback-2026-07-01");
    expect(params.messages[0]!.content).toContain('<file path="validators/target.ak">');
    expect(params.messages[0]!.content).not.toMatch(/FLAW|datum_hijacking/);
    expect(r.validator).toBe("vulnerable/datum_hijacking");
    expect(r.hypotheses).toHaveLength(1);
    expect(r.files[0]!.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("keeps a dropped hypothesis with its reason", async () => {
    const client = fakeClient({ hypotheses: [good, { ...good, quote: "not in the file" }], notes: "" });
    const r = await research({ engine: apiEngine(client), root: ROOT, validatorFile: DH, blind: true });
    expect(r.hypotheses).toHaveLength(1);
    expect(r.dropped).toHaveLength(1);
  });

  it("fails loudly on a refusal instead of reporting nothing found", async () => {
    await expect(
      research({ engine: apiEngine(fakeClient(null, "refusal")), root: ROOT, validatorFile: DH, blind: true }),
    ).rejects.toThrow(/declined/);
  });

  describe("on Claude Code (claude -p)", () => {
    const answer = (over: object) => JSON.stringify({
      type: "result",
      is_error: false,
      stop_reason: "end_turn",
      result: "",
      structured_output: { hypotheses: [good], notes: "" },
      modelUsage: { "claude-sonnet-5-5": {} },
      total_cost_usd: 0.05,
      ...over,
    });

    it("runs print mode with no tools, the system prompt and the schema", async () => {
      let seen: { args: string[]; stdin: string } | undefined;
      const engine = claudeCodeEngine(async (args, stdin) => {
        seen = { args, stdin };
        return answer({});
      });
      const r = await research({ engine, root: ROOT, validatorFile: DH, blind: true, model: "claude-sonnet-5-5" });
      const arg = (name: string) => seen!.args[seen!.args.indexOf(name) + 1];
      expect(seen!.args[0]).toBe("-p");
      expect(arg("--tools")).toBe("");
      expect(arg("--model")).toBe("claude-sonnet-5-5");
      expect(arg("--system-prompt")).toContain("Vulnerability Researcher");
      const schema = JSON.parse(arg("--json-schema")!);
      expect(schema.properties).toHaveProperty("hypotheses");
      expect(schema).not.toHaveProperty("$schema");
      expect(seen!.stdin).toContain('<file path="validators/target.ak">');
      expect(r.engine).toBe("Claude Code (subscription)");
      expect(r.model).toBe("claude-sonnet-5-5");
      expect(r.hypotheses).toHaveLength(1);
    });

    it("fails on an error or an output that does not match the schema", async () => {
      for (const over of [{ is_error: true }, { structured_output: { hypotheses: "none" } }, { structured_output: undefined }]) {
        const engine = claudeCodeEngine(async () => answer(over));
        await expect(research({ engine, root: ROOT, validatorFile: DH, blind: true })).rejects.toThrow(/no structured output/);
      }
    });

    it("retries a declined request on the fallback model", async () => {
      const models: string[] = [];
      const engine = claudeCodeEngine(async (args) => {
        const model = args[args.indexOf("--model") + 1]!;
        models.push(model);
        return model === "claude-sonnet-5-5"
          ? answer({ stop_reason: "refusal", structured_output: undefined, result: "declined" })
          : answer({ modelUsage: { [model]: {} } });
      });
      const r = await research({ engine, root: ROOT, validatorFile: DH, blind: true, model: "claude-sonnet-5-5" });
      expect(models).toEqual(["claude-sonnet-5-5", "claude-sonnet-5"]);
      expect(r.model).toBe("claude-sonnet-5");
      expect(r.usage).toMatchObject({ declinedBy: "claude-sonnet-5-5" });
    });

    it("fails on a refusal", async () => {
      const engine = claudeCodeEngine(async () => answer({ stop_reason: "refusal", structured_output: undefined }));
      await expect(research({ engine, root: ROOT, validatorFile: DH, blind: true })).rejects.toThrow(/declined/);
    });
  });
});

describe("evaluation", () => {
  const base = { schema: "sentinel-research/1", validatorFile: "", blind: true, model: "m", generatedAt: "", files: [], dropped: [], notes: "", stopReason: "end_turn" } as const;
  const flaw = locate(ROOT, CATALOG.find((e) => e.id === "datum-hijacking")!.vulnerable.flaw);
  const hyp = (category: string, start: number, end: number) => ({
    id: "x",
    category,
    validator: "v",
    location: { file: DH, startLine: start, endLine: end, excerpt: "" },
    explanation: "Missing check. More.",
    conditions: [],
  });

  it("passes a vulnerable validator when the flaw is found where it is", () => {
    const r = { ...base, validator: "vulnerable/datum_hijacking", hypotheses: [hyp("datum-hijacking", flaw.startLine, flaw.startLine)] };
    expect(scoreCase(ROOT, r as never)).toMatchObject({ pass: true });
  });

  it("fails it when the category is right but the lines are elsewhere", () => {
    const r = { ...base, validator: "vulnerable/datum_hijacking", hypotheses: [hyp("datum-hijacking", 1, 2)] };
    const s = summarize(ROOT, [r as never]);
    expect(s.detected).toBe("0/1");
    expect(s.wronglyLocated).toEqual(["vulnerable/datum_hijacking"]);
  });

  it("fails a fixed validator still reported in the same category, and lists others", () => {
    const r = {
      ...base,
      validator: "fixed/datum_hijacking",
      hypotheses: [hyp("datum-hijacking", 1, 2), hyp("unchecked-inputs", 3, 4)],
    };
    const c = scoreCase(ROOT, r as never)!;
    expect(c.pass).toBe(false);
    expect(c.others).toEqual(["unchecked-inputs at lines 3-4"]);
  });
});
