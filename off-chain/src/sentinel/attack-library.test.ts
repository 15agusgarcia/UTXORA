// The attack library and its regression run: every case file is valid, and a
// verdict that changes is reported as a regression, never as a pass.

import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { loadLibrary } from "./attack-library.js";
import { judge, regress } from "./regress.js";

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
