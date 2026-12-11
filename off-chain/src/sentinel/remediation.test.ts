// Remediation's deterministic parts: applying edits to the real files, and
// telling a regression from a test that was expected to change.

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { applyEdits, regressionTests, unifiedDiff } from "./remediation.js";
import { collectSources } from "./researcher.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const DH = "on-chain/validators/vulnerable/datum_hijacking.ak";
const files = collectSources(ROOT, DH, true);
const lines = files[0]!.original;
const lineOf = (text: string) => lines.findIndex((l) => l.includes(text)) + 1;

describe("applyEdits", () => {
  it("replaces a line range in the real file, keeping hidden lines elsewhere", () => {
    const n = lineOf("Withdraw -> list.has");
    const { contents, problems } = applyEdits(files, [
      { file: "validators/target.ak", startLine: n, endLine: n, quote: "Withdraw -> list.has(tx.extra_signatories, vault.owner)", replacement: "      Withdraw -> False" },
    ]);
    expect(problems).toEqual([]);
    const out = contents.get(DH)!.split("\n");
    expect(out[n - 1]).toBe("      Withdraw -> False");
    expect(out).toHaveLength(lines.length);
    expect(contents.get(DH)).toContain("// DELIBERATELY VULNERABLE");
    expect(contents.get(DH)).toContain("test attack_rewrites_the_owner");
  });

  it("restores the validator's real name that blind mode hid", () => {
    const n = lineOf("validator datum_hijacking");
    const { contents, problems } = applyEdits(files, [
      { file: "validators/target.ak", startLine: n, endLine: n, quote: "validator target", replacement: "validator target {" },
    ]);
    expect(problems).toEqual([]);
    expect(contents.get(DH)!.split("\n")[n - 1]).toBe("validator datum_hijacking {");
  });

  it("can insert lines by replacing one with several", () => {
    const n = lineOf("Withdraw -> list.has");
    const { contents } = applyEdits(files, [
      { file: "validators/target.ak", startLine: n, endLine: n, quote: "Withdraw", replacement: `${lines[n - 1]}\n      // added` },
    ]);
    expect(contents.get(DH)!.split("\n")).toHaveLength(lines.length + 1);
  });

  it("refuses a wrong quote, a package file, overlaps and out-of-range lines", () => {
    const n = lineOf("Withdraw -> list.has");
    const edit = { file: "validators/target.ak", startLine: n, endLine: n, quote: "Withdraw", replacement: "x" };
    expect(applyEdits(files, [{ ...edit, quote: "not there" }]).problems[0]).toMatch(/quote/);
    expect(applyEdits(files, [{ ...edit, startLine: 900, endLine: 901 }]).problems[0]).toMatch(/outside/);
    expect(applyEdits(files, [edit, { ...edit, startLine: n - 1 }]).problems.join()).toMatch(/overlap/);
    const vesting = collectSources(ROOT, "on-chain/validators/vesting.ak", false);
    const pkg = vesting.find((f) => f.path.includes("/build/packages/"))!;
    expect(applyEdits(vesting, [{ file: pkg.shownPath, startLine: 1, endLine: 1, quote: pkg.original[0]!, replacement: "" }]).problems[0]).toMatch(/package/);
  });
});

describe("regressionTests", () => {
  const before = { "m/honest": "pass", "m/attack_works": "pass", "other/x": "pass" };

  it("counts a flipped test as a regression unless it was declared", () => {
    const after = { "m/honest": "fail", "m/attack_works": "fail", "other/x": "pass" };
    const r = regressionTests(before, after, [{ test: "attack_works", reason: "encodes the flaw" }]);
    expect(r.regressions).toEqual(["m/honest"]);
    expect(r.expectedChanges).toEqual(["m/attack_works"]);
  });

  it("treats a test that disappeared as a regression", () => {
    expect(regressionTests(before, { "m/attack_works": "pass", "other/x": "pass" }, []).regressions).toEqual(["m/honest"]);
  });

  it("reports a declared change that did not happen", () => {
    expect(regressionTests(before, before, [{ test: "attack_works", reason: "" }]).unexpectedlyStillPassing).toEqual(["attack_works"]);
  });
});

describe("unifiedDiff", () => {
  it("labels the file and shows the change", async () => {
    const d = await unifiedDiff("a\nb\n", "a\nc\n", "on-chain/x.ak");
    expect(d).toContain("--- a/on-chain/x.ak");
    expect(d).toContain("-b");
    expect(d).toContain("+c");
  });
});
