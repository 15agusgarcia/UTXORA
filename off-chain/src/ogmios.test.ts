// Only a failed script counts as a validator rejection; any other failure of
// an evaluation (network, unknown inputs) must not.

import { ScriptEvaluationError, TxBuildError, type UTxO } from "@meshsdk/core";
import { describe, expect, it } from "vitest";

import { scriptRejection, toOgmiosUtxo } from "./ogmios.js";

const failure = { tag: "SPEND" as const, index: 0, message: "validator said no", logs: ["trace"] };
const evaluationFailed = (cause: unknown, failures: unknown[] = []) =>
  new TxBuildError("EVALUATION_FAILED" as never, "script evaluation failed", {
    details: { tx: "84", failures },
    cause,
  } as never);

describe("scriptRejection", () => {
  it("is a rejection when a script failed", () => {
    const reason = scriptRejection(evaluationFailed(new ScriptEvaluationError("failed", [failure])));
    expect(reason).toContain("SPEND[0]: validator said no");
    expect(reason).toContain("traces: trace");
  });

  it("is a rejection when the builder lists failed parts", () => {
    expect(scriptRejection(evaluationFailed(new Error("x"), [{ ...failure, part: "spend" }]))).toBeDefined();
  });

  it("is not a rejection when the evaluator itself failed", () => {
    expect(scriptRejection(evaluationFailed(new Error("Ogmios answered HTTP 502")))).toBeUndefined();
  });

  it("is not a rejection for any other error", () => {
    expect(scriptRejection(new Error("insufficient funds"))).toBeUndefined();
  });
});

describe("toOgmiosUtxo", () => {
  it("keeps the value and the inline datum", () => {
    const policy = "ab".repeat(28);
    const utxo: UTxO = {
      input: { txHash: "cd".repeat(32), outputIndex: 1 },
      output: {
        address: "addr_test1xyz",
        amount: [
          { unit: "lovelace", quantity: "2000000" },
          { unit: `${policy}746f6b656e`, quantity: "1" },
        ],
        plutusData: "d87980",
      },
    };
    expect(toOgmiosUtxo(utxo)).toEqual({
      transaction: { id: "cd".repeat(32) },
      index: 1,
      address: "addr_test1xyz",
      value: { ada: { lovelace: 2_000_000n }, [policy]: { "746f6b656e": 1n } },
      datum: "d87980",
    });
  });

  it("refuses a reference script rather than sending it without its language", () => {
    const utxo: UTxO = {
      input: { txHash: "cd".repeat(32), outputIndex: 0 },
      output: { address: "addr_test1xyz", amount: [{ unit: "lovelace", quantity: "1" }], scriptRef: "4e4d01" },
    };
    expect(() => toOgmiosUtxo(utxo)).toThrow(/not supported yet/);
  });
});
