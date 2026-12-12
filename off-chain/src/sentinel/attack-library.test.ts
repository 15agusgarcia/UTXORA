// The attack library and its regression run: every case file is valid, and a
// verdict that changes is reported as a regression, never as a pass.

import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { loadLibrary } from "./attack-library.js";
import { judge, regress, runLab } from "./regress.js";

describe("the library", () => {
  const cases = loadLibrary();

  it("holds the vesting cases and the lab findings", () => {
    expect(cases.filter((c) => c.target.kind === "vesting").length).toBeGreaterThanOrEqual(8);
    expect(cases.filter((c) => c.target.kind === "lab").length).toBeGreaterThanOrEqual(7);
    expect(new Set(cases.map((c) => c.id)).size).toBe(cases.length);
  });

  it("expects every vesting attack to be Rejected, and every lab finding Confirmed then Rejected", () => {
    for (const c of cases) {
      expect(c.expect, c.id).toEqual(c.target.kind === "vesting" ? { vesting: "Rejected" } : { vulnerable: "Confirmed", fixed: "Rejected" });
    }
  });

  it("refuses a case that expects the wrong verdicts for its target", () => {
    const dir = mkdtempSync(join(tmpdir(), "library-"));
    const c = { ...cases.find((x) => x.target.kind === "vesting")!, expect: { vulnerable: "Confirmed", fixed: "Rejected" } };
    writeFileSync(join(dir, `${c.id}.json`), JSON.stringify(c));
    expect(() => loadLibrary(dir)).toThrow(/expects vesting/);
  });

  it("refuses a file whose name is not its id", () => {
    const dir = mkdtempSync(join(tmpdir(), "library-"));
    writeFileSync(join(dir, "other.json"), JSON.stringify(cases[0]));
    expect(() => loadLibrary(dir)).toThrow(/must be/);
  });

  it("refuses an invalid plan", () => {
    const dir = mkdtempSync(join(tmpdir(), "library-"));
    const c = structuredClone(cases.find((x) => x.target.kind === "vesting")!);
    c.plan.check.spent = ["nowhere"];
    writeFileSync(join(dir, `${c.id}.json`), JSON.stringify(c));
    expect(() => loadLibrary(dir)).toThrow(/invalid plan/);
  });
});

describe("judge", () => {
  it("passes only when every verdict is the expected one", () => {
    expect(judge({ vesting: "Rejected" }, { vesting: "Rejected" })).toBe("pass");
    expect(judge({ vulnerable: "Confirmed", fixed: "Rejected" }, { vulnerable: "Confirmed", fixed: "Rejected" })).toBe("pass");
  });

  it("is a regression when an attack that was rejected works", () => {
    expect(judge({ vesting: "Rejected" }, { vesting: "Confirmed" })).toBe("regression");
    expect(judge({ vulnerable: "Confirmed", fixed: "Rejected" }, { vulnerable: "Confirmed", fixed: "Confirmed" })).toBe("regression");
  });

  it("is an error, not a pass, when a run did not reach a verdict", () => {
    expect(judge({ vesting: "Rejected" }, { vesting: "Execution Error" })).toBe("error");
    expect(judge({ vulnerable: "Confirmed", fixed: "Rejected" }, { vulnerable: "Confirmed", fixed: "Skipped" })).toBe("error");
  });

  it("is skipped when nothing was run", () => {
    expect(judge({ vesting: "Rejected" }, { vesting: "Skipped" })).toBe("skipped");
  });
});

describe("regress", () => {
  it("reports a case that stops getting its verdict, and turns a crash into an error", async () => {
    const [a, b, c] = loadLibrary().filter((x) => x.target.kind === "vesting");
    const out = await regress([a!, b!, c!], async (x) => {
      if (x.id === a!.id) return { got: { vesting: "Rejected" }, observed: "" };
      if (x.id === b!.id) return { got: { vesting: "Confirmed" }, observed: "accepted" };
      throw new Error("node unreachable");
    });
    expect(out.map((r) => r.status)).toEqual(["pass", "regression", "error"]);
    expect(out[2]!.observed).toBe("node unreachable");
  });
});

describe("runLab", () => {
  const withAttempts = { ...loadLibrary().find((c) => c.id === "lab-unchecked_inputs-datum-hijacking-3-p1")! };
  const once = loadLibrary().find((c) => c.target.kind === "lab" && !c.attempts)!;
  const script = (answers: Record<"vulnerable" | "fixed", ("Confirmed" | "Rejected")[]>) => {
    const used = { vulnerable: 0, fixed: 0 };
    return async (variant: "vulnerable" | "fixed") => ({ verdict: answers[variant][used[variant]++] ?? answers[variant].at(-1)!, observed: variant });
  };

  it("retries the vulnerable run until the attack works", async () => {
    const r = await runLab(withAttempts, script({ vulnerable: ["Rejected", "Rejected", "Confirmed"], fixed: ["Rejected"] }));
    expect(r.got).toEqual({ vulnerable: "Confirmed", fixed: "Rejected" });
  });

  it("is a regression when the attack never works", async () => {
    const r = await runLab(withAttempts, script({ vulnerable: ["Rejected"], fixed: ["Rejected"] }));
    expect(judge({ vulnerable: "Confirmed", fixed: "Rejected" }, r.got)).toBe("regression");
  });

  it("gives the fixed validator no leniency: one run that works is a failure", async () => {
    const r = await runLab(withAttempts, script({ vulnerable: ["Confirmed"], fixed: ["Rejected", "Rejected", "Confirmed"] }));
    expect(r.got.fixed).toBe("Confirmed");
    expect(judge({ vulnerable: "Confirmed", fixed: "Rejected" }, r.got)).toBe("regression");
  });

  it("runs a case without attempts once on each variant", async () => {
    let calls = 0;
    await runLab(once, async () => ({ verdict: (calls++, "Rejected" as const), observed: "" }));
    expect(calls).toBe(2);
  });

  it("only accepts attempts on a lab case that expects Confirmed", () => {
    const dir = mkdtempSync(join(tmpdir(), "library-"));
    const c = { ...loadLibrary().find((x) => x.target.kind === "vesting")!, attempts: 3 };
    writeFileSync(join(dir, `${c.id}.json`), JSON.stringify(c));
    expect(() => loadLibrary(dir)).toThrow(/attempts only applies/);
  });
});
