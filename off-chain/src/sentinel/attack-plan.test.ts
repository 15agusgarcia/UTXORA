// The attack-plan language without a chain: data expressions, and the
// validation that keeps a generated plan inside the executor's rules.

import { describe, expect, it } from "vitest";

import { type AttackPlan, describePlan, refsOf, toData, validatePlan } from "./attack-plan.js";
import { DATUM_HIJACKING_PLAN } from "./reference-plans.js";

const ctx = {
  keyHash: (a: string) => ({ user: "aa", attacker: "bb", admin: "cc" })[a]!,
  txHash: () => "ff".repeat(32),
  outputIndex: () => 1,
  policyId: () => "11".repeat(28),
  assetName: () => "434f4e464947",
  time: (offset: number) => 1_000_000 + offset,
};

describe("data expressions", () => {
  it("builds constructors, ints, bytes, lists, Bool and Option", () => {
    expect(toData("con0(int(5), bytes(AB01), list(true, false), some(none))", ctx)).toEqual({
      alternative: 0,
      fields: [5n, "ab01", [{ alternative: 1, fields: [] }, { alternative: 0, fields: [] }], { alternative: 0, fields: [{ alternative: 1, fields: [] }] }],
    });
  });

  it("resolves keys, output references and tokens", () => {
    expect(toData("con2(keyHash(attacker), outRef(o), policyId(t), assetName(t))", ctx)).toEqual({
      alternative: 2,
      fields: ["bb", { alternative: 0, fields: ["ff".repeat(32), 1n] }, "11".repeat(28), "434f4e464947"],
    });
  });

  it("lists what an expression refers to", () => {
    expect(refsOf("con0(keyHash(user), txHash(o1), outputIndex(o1), assetName(t))")).toEqual({
      actors: ["user"],
      outputs: ["o1", "o1"],
      tokens: ["t"],
    });
  });

  it.each(["con0(", "int(1.5)", "bytes(abc)", "eval(x)", "con0() extra", "con(1)"])("rejects %s", (text) => {
    expect(() => toData(text, ctx)).toThrow();
  });
});

describe("validatePlan", () => {
  it("accepts the reference datum-hijacking plan", () => {
    expect(validatePlan(DATUM_HIJACKING_PLAN)).toEqual([]);
  });

  const broken = (change: (p: AttackPlan) => void) => {
    const plan = structuredClone(DATUM_HIJACKING_PLAN);
    change(plan);
    return validatePlan(plan).join("\n");
  };

  it("keeps attack transactions to the attacker", () => {
    expect(broken((p) => (p.attack[0]!.payer = "user"))).toMatch(/paid and signed by the attacker/);
  });

  it("allows only the payer to sign", () => {
    expect(broken((p) => (p.attack[1]!.signers = ["user"]))).toMatch(/only the payer/);
  });

  it("refuses to spend someone else's wallet output", () => {
    expect(
      broken((p) => {
        p.setup[0]!.outputs.push({ label: "users_coins", to: "user", lovelace: 5_000_000, tokens: [] });
        p.attack[0]!.spend.push({ utxo: "users_coins" });
      }),
    ).toMatch(/belongs to user/);
  });

  it("needs outputs to exist before they are used", () => {
    expect(broken((p) => (p.setup[0]!.spend = [{ utxo: "hijacked", redeemer: "con0()" }]))).toMatch(/not created before/);
  });

  it("needs a redeemer for a script output", () => {
    expect(broken((p) => delete p.attack[0]!.spend[0]!.redeemer)).toMatch(/needs a redeemer/);
  });

  it("needs a value predicate, not only spent outputs", () => {
    expect(broken((p) => delete p.check.netOutOfScript)).toMatch(/value predicate/);
  });

  it("rejects bad data and unknown names", () => {
    expect(broken((p) => (p.attack[0]!.outputs[0]!.datum = "con0(keyHash(mallory))"))).toMatch(/unknown actor/);
    expect(broken((p) => (p.attack[0]!.spend[0]!.redeemer = "con0(("))).toMatch(/redeemer/);
  });

  it("lets only admin mint, once per token", () => {
    expect(
      broken((p) => {
        p.tokens = [{ label: "cfg", name: "CONFIG" }];
        p.setup[0]!.mint = ["cfg"];
      }),
    ).toMatch(/only admin can mint/);
  });
});

describe("describePlan", () => {
  it("summarizes the attack for the report", () => {
    const d = describePlan(DATUM_HIJACKING_PLAN);
    expect(d.scriptInputs).toBe(1);
    expect(d.datum).toBe("con0(keyHash(attacker))");
    expect(d.redeemer).toBe("con0(); con1()");
  });
});

describe("time and validity", () => {
  it("reads the chain's time plus an offset", () => {
    expect(toData("int(1)", ctx)).toBe(1n);
    expect(toData("con0(time(-600000), time(1800000))", ctx)).toEqual({ alternative: 0, fields: [400_000n, 2_800_000n] });
  });

  it("refers to no output or token", () => {
    expect(refsOf("time(5)")).toEqual({ actors: [], outputs: [], tokens: [] });
  });

  it("rejects a time offset that is not an integer", () => {
    expect(() => toData("time(soon)", ctx)).toThrow();
  });

  it("lets a plan read an existing output but not spend it", () => {
    const base = DATUM_HIJACKING_PLAN as AttackPlan;
    const tx = { ...base.attack[0]!, referenceInputs: ["settings"], spend: [] };
    const plan = { ...base, attack: [tx] };
    expect(validatePlan(plan).join()).toContain('reference input "settings"');
    expect(validatePlan(plan, { existing: ["settings"] }).join()).not.toContain("settings");
    const spends = { ...base, attack: [{ ...tx, spend: [{ utxo: "settings", redeemer: "con0()" }] }] };
    expect(validatePlan(spends, { existing: ["settings"] }).join()).toContain("only the payer's outputs can be spent");
  });
});
