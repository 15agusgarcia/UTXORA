// The Preprod evaluation of a plan, with stub builders instead of a node: how
// the two evaluators' answers become a verdict. The real scripts are run by
// `just -f off-chain/Justfile attack --preprod`.

import { pubKeyAddress, ScriptEvaluationError, serializeAddressObj, TxBuildError, TxBuilder, type UTxO } from "@meshsdk/core";
import { describe, expect, it } from "vitest";

import type { SettingsRef } from "../contract.js";
import { pausableVestingScript } from "../vesting.js";
import type { AttackPlan } from "./attack-plan.js";
import { evaluatePlanOnPreprod, type Outcome, type PreprodTarget } from "./preprod-executor.js";

const PAYER = serializeAddressObj(pubKeyAddress("62e56d61a9245e43e32722ff362b88872b2c1603583e08da71100ca6"), 0);
// A real script bound to a made-up Settings instance: the builders are stubs.
const SCRIPT = pausableVestingScript(new TxBuilder({ network: "preprod" }), {
  policyId: "23326edceb0eeb50e4405b6c8fdabcf4de5368121ea2c966b767d29c",
  tokenName: "aa",
} as SettingsRef);
const SCRIPT_ADDR = SCRIPT.address;
const settingsUtxo: UTxO = {
  input: { txHash: "ee".repeat(32), outputIndex: 0 },
  output: { address: SCRIPT_ADDR, amount: [{ unit: "lovelace", quantity: "3000000" }], plutusData: "d87980" },
};

/** A builder that answers by the transaction's order: the n-th build gets answers[n]. */
function stub(answers: Outcome[]): TxBuilder {
  let n = 0;
  return {
    build: async () => {
      const a = answers[Math.min(n++, answers.length - 1)]!;
      if (a.result === "accepted") return {};
      throw new Error(a.detail);
    },
  } as unknown as TxBuilder;
}
const ok: Outcome = { result: "accepted", detail: "" };

const target = (local: TxBuilder, node: TxBuilder): PreprodTarget => ({
  script: SCRIPT,
  settingsUtxo,
  payer: PAYER,
  now: async () => 1_800_000_000_000,
  local,
  node,
});

const plan = (over: Partial<AttackPlan> = {}): AttackPlan => ({
  title: "Take the locked funds",
  description: "d",
  property: "Only the beneficiary can take what is locked.",
  params: [],
  tokens: [],
  control: [
    {
      label: "honest", payer: "user", spend: [], referenceInputs: ["settings"], mint: [], signers: ["user"],
      outputs: [{ label: "locked", to: "script", lovelace: 10_000_000, datum: "con0(time(-1000), time(1000))", tokens: [] }],
    },
    {
      label: "honest_claim", payer: "user", spend: [{ utxo: "locked", redeemer: "con0()" }], referenceInputs: ["settings"], mint: [], signers: ["user"],
      outputs: [{ label: "paid", to: "user", lovelace: 9_500_000, tokens: [] }],
    },
  ],
  setup: [
    {
      label: "victim", payer: "user", spend: [], referenceInputs: [], mint: [], signers: [],
      outputs: [{ label: "victim_lock", to: "script", lovelace: 10_000_000, datum: "con0(keyHash(user))", tokens: [] }],
    },
  ],
  attack: [
    {
      label: "steal", payer: "attacker", spend: [{ utxo: "victim_lock", redeemer: "con0()" }], referenceInputs: ["settings"],
      mint: [], signers: ["attacker"], validFromNow: true,
      outputs: [{ label: "loot", to: "attacker", lovelace: 9_000_000, tokens: [] }],
    },
  ],
  check: { spent: ["victim_lock"], paidTo: [], netOutOfScript: 5_000_000 },
  ...over,
});

const rejected = (why: string): Outcome => ({ result: "rejected", detail: why });
// An Error that is not a script failure is "error", not a rejection.
const broken: Outcome = { result: "error", detail: "Ogmios answered HTTP 502" };

describe("evaluatePlanOnPreprod", () => {
  it("is Rejected when both evaluators refuse the attack", async () => {
    // build 1 = control; build 2 = attack (script failures need a TxBuildError, stubbed below)
    const refuse = () =>
      ({
      build: (() => {
        let n = 0;
        return async () => {
          if (n++ === 0) return {};
          throw new TxBuildError("EVALUATION_FAILED" as never, "script evaluation failed", {
            details: { tx: "84", failures: [] },
            cause: new ScriptEvaluationError("failed", [{ tag: "SPEND", index: 0, message: "no", logs: [] }]),
          } as never);
        };
      })(),
    }) as unknown as TxBuilder;
    const result = await evaluatePlanOnPreprod(target(refuse(), refuse()), plan());
    expect(result.verdict).toBe("Rejected");
    expect(result.evaluations.map((e) => `${e.phase}:${e.label}`)).toEqual(["control:honest_claim", "attack:steal"]);
  });

  it("is Confirmed when both accept an attack whose check holds", async () => {
    const result = await evaluatePlanOnPreprod(target(stub([ok]), stub([ok])), plan());
    expect(result.verdict).toBe("Confirmed");
    expect(result.metrics).toMatchObject({ spent: { victim_lock: true }, netOutOfScript: "10000000", paidTo: { attacker: "9000000" } });
  });

  it("is Inconclusive when they accept but the check does not hold", async () => {
    const result = await evaluatePlanOnPreprod(target(stub([ok]), stub([ok])), plan({ check: { spent: ["victim_lock"], paidTo: [], netOutOfScript: 50_000_000 } }));
    expect(result.verdict).toBe("Inconclusive");
  });

  it("is an Execution Error when the evaluators disagree", async () => {
    const result = await evaluatePlanOnPreprod(target(stub([ok]), stub([ok, { result: "rejected", detail: "x" }])), plan());
    expect(result.verdict).toBe("Execution Error");
  });

  it("never counts an unreachable node as a rejection", async () => {
    const result = await evaluatePlanOnPreprod(target(stub([ok]), stub([ok, broken])), plan());
    expect(result.verdict).toBe("Execution Error");
    expect(result.observed).toContain("could not be evaluated");
  });

  it("is an Execution Error when the control is refused", async () => {
    const result = await evaluatePlanOnPreprod(target(stub([broken]), stub([ok])), plan());
    expect(result.verdict).toBe("Execution Error");
    expect(result.observed).toContain("control honest_claim");
    expect(result.evaluations).toHaveLength(1);
  });

  it("does not evaluate a plan that mints, or one that is invalid", async () => {
    const minting = plan();
    minting.tokens = [{ label: "t", name: "T" }];
    minting.control[0]!.payer = "admin";
    minting.control[0]!.signers = ["admin"];
    minting.control[0]!.mint = ["t"];
    expect((await evaluatePlanOnPreprod(target(stub([ok]), stub([ok])), minting)).observed).toContain("mints a token");
    const invalid = plan({ check: { spent: ["nowhere"], paidTo: [], netOutOfScript: 1 } });
    expect((await evaluatePlanOnPreprod(target(stub([ok]), stub([ok])), invalid)).observed).toContain("invalid plan");
  });
});

describe("the plan language and the vesting protocol", () => {
  it("writes the vesting datum and the redeemers exactly as the off-chain code does", async () => {
    const { claimRedeemer, cancelRedeemer, vestingDatumToData } = await import("@contracts-library/meshjs");
    const { serializeData } = await import("@meshsdk/core");
    const { toData } = await import("./attack-plan.js");
    const ctx = {
      keyHash: (a: string) => (a === "user" ? "11".repeat(28) : "22".repeat(28)),
      txHash: () => "",
      outputIndex: () => 0,
      policyId: () => "",
      assetName: () => "",
      time: (offset: number) => 1_800_000_000_000 + offset,
    };
    const expr =
      "con0(con0(keyHash(user)), con0(keyHash(attacker)), list(con0(bytes(), bytes(), int(10000000))), time(-600000), time(1800000), time(3600000))";
    const datum = {
      beneficiary: { kind: "key" as const, hash: "11".repeat(28) },
      locker: { kind: "key" as const, hash: "22".repeat(28) },
      vesting: [{ policyId: "", assetName: "", total: 10_000_000n }],
      startTime: 1_800_000_000_000 - 600_000,
      endTime: 1_800_000_000_000 + 1_800_000,
      recoveryTime: 1_800_000_000_000 + 3_600_000,
    };
    expect(serializeData(toData(expr, ctx), "Mesh")).toBe(serializeData(vestingDatumToData(datum), "Mesh"));
    expect(serializeData(toData("con0()", ctx), "Mesh")).toBe(serializeData(claimRedeemer(), "Mesh"));
    expect(serializeData(toData("con1()", ctx), "Mesh")).toBe(serializeData(cancelRedeemer(), "Mesh"));
  });
});

describe("the hand-written vesting plans", () => {
  it("are valid and judged by the evaluators with a control first", async () => {
    const { VESTING_PREPROD_PLANS } = await import("./reference-plans.js");
    const { validatePlan } = await import("./attack-plan.js");
    expect(VESTING_PREPROD_PLANS.length).toBeGreaterThanOrEqual(4);
    for (const r of VESTING_PREPROD_PLANS) {
      expect(validatePlan(r.plan, { existing: ["settings"] }), r.id).toEqual([]);
      const result = await evaluatePlanOnPreprod(target(stub([ok]), stub([ok])), r.plan);
      expect(result.evaluations.map((e) => e.phase), r.id).toEqual(["control", "attack"]);
    }
  });
});

describe("a control that never runs the validator", () => {
  it("is refused: it proves nothing", async () => {
    const p = plan();
    p.control = p.control.slice(0, 1);
    const result = await evaluatePlanOnPreprod(target(stub([ok]), stub([ok])), p);
    expect(result.verdict).toBe("Execution Error");
    expect(result.observed).toContain("never runs the validator");
  });
});
