// The Verifier's fixed rules: a review can only make a verdict more cautious,
// and a proposed check can only be stricter.

import { describe, expect, it } from "vitest";

import { checkHolds, tighten } from "./attack-plan.js";
import type { PlanResult } from "./executor.js";
import { DATUM_HIJACKING_PLAN as plan } from "./reference-plans.js";
import { finalVerdict, type Review } from "./verifier.js";

const sound: Review = { faithful: true, faithfulReason: "", honestReach: "", checkSound: true, stricterCheck: { netOutOfScript: null, paidTo: [] } };
const result = (verdict: PlanResult["verdict"], netOut = "10000000"): PlanResult => ({
  verdict,
  setupTxs: [],
  attackTxs: [],
  expected: "",
  observed: "observed",
  scriptHash: "",
  metrics: { spent: { vault: true, hijacked: true }, netOutOfScript: netOut, paidTo: {} },
});

describe("tighten", () => {
  it("only raises netOutOfScript and only lowers paidTo", () => {
    const check = { spent: ["a"], netOutOfScript: 10, paidTo: [{ actor: "user" as const, lessThan: 100 }] };
    expect(tighten(check, { netOutOfScript: 5, paidTo: [{ actor: "user", lessThan: 500 }] })).toEqual(check);
    expect(tighten(check, { netOutOfScript: 20, paidTo: [{ actor: "user", lessThan: 50 }] })).toEqual({
      spent: ["a"],
      netOutOfScript: 20,
      paidTo: [{ actor: "user", lessThan: 50 }],
    });
  });

  it("can add a predicate but never drop one", () => {
    const check = { spent: ["a"], paidTo: [{ actor: "user" as const, lessThan: 100 }] };
    const t = tighten(check, { netOutOfScript: 7, paidTo: [{ actor: "admin", lessThan: 3 }] });
    expect(t.netOutOfScript).toBe(7);
    expect(t.paidTo).toHaveLength(2);
    expect(t.spent).toEqual(["a"]);
  });
});

describe("checkHolds", () => {
  it("needs every part", () => {
    const m = { spent: { a: true }, netOutOfScript: "10", paidTo: { user: "4" } };
    expect(checkHolds({ spent: ["a"], netOutOfScript: 10, paidTo: [{ actor: "user", lessThan: 5 }] }, m).holds).toBe(true);
    expect(checkHolds({ spent: ["a"], netOutOfScript: 11, paidTo: [] }, m).holds).toBe(false);
    expect(checkHolds({ spent: ["a"], paidTo: [{ actor: "user", lessThan: 4 }] }, m).holds).toBe(false);
    expect(checkHolds({ spent: ["b"], netOutOfScript: 1, paidTo: [] }, m).holds).toBe(false);
  });
});

describe("finalVerdict", () => {
  it("keeps a Confirmed with a faithful plan and a sound check", () => {
    expect(finalVerdict(result("Confirmed"), plan, sound).final).toBe("Confirmed");
  });

  it("keeps a Confirmed whose metrics meet the stricter check", () => {
    const r = finalVerdict(result("Confirmed", "18000000"), plan, { ...sound, checkSound: false, stricterCheck: { netOutOfScript: 16_000_001, paidTo: [] } });
    expect(r.final).toBe("Confirmed");
    expect(r.check.netOutOfScript).toBe(16_000_001);
  });

  it("lowers a Confirmed whose metrics miss the stricter check", () => {
    const r = finalVerdict(result("Confirmed", "10000000"), plan, { ...sound, checkSound: false, stricterCheck: { netOutOfScript: 16_000_001, paidTo: [] } });
    expect(r.final).toBe("Inconclusive");
  });

  it("ignores a 'stricter' check that is looser", () => {
    const r = finalVerdict(result("Confirmed", "9000000"), plan, { ...sound, checkSound: false, stricterCheck: { netOutOfScript: 1, paidTo: [] } });
    expect(r.check.netOutOfScript).toBe(10_000_000);
    expect(r.final).toBe("Inconclusive");
  });

  it("lowers a Rejected from an unfaithful plan to Inconclusive", () => {
    const r = finalVerdict(result("Rejected"), plan, { ...sound, faithful: false, faithfulReason: "used Withdraw" });
    expect(r.final).toBe("Inconclusive");
    expect(r.reason).toContain("used Withdraw");
  });

  it("lowers a Confirmed from an unfaithful plan", () => {
    expect(finalVerdict(result("Confirmed"), plan, { ...sound, faithful: false }).final).toBe("Inconclusive");
  });

  it("never raises a verdict", () => {
    const generous = { ...sound, faithful: true, checkSound: true };
    for (const v of ["Rejected", "Inconclusive", "Execution Error"] as const) {
      expect(finalVerdict(result(v), plan, generous).final).toBe(v);
    }
  });

  it("is Inconclusive when the check is unsound and there are no metrics", () => {
    const r = { ...result("Confirmed"), metrics: undefined };
    expect(finalVerdict(r, plan, { ...sound, checkSound: false }).final).toBe("Inconclusive");
  });
});
