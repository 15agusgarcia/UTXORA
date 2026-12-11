// The report is built from the committed evidence of the last run, and every
// catalog anchor still points at exactly one place in the Aiken sources.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { CATALOG } from "./catalog.js";
import { buildReport, locate, type RawRun, renderMarkdown } from "./report.js";

const root = resolve("..");
const run = JSON.parse(
  readFileSync(resolve(root, "reports/sentinel/lab-results.json"), "utf-8"),
) as RawRun;
const report = buildReport({ root, run, sourceCommit: "test", generatedAt: "2026-01-01T00:00:00Z" });

describe("attack catalog", () => {
  for (const entry of CATALOG) {
    it(`${entry.id}: the flaw and the fix are located in the code`, () => {
      const flaw = locate(root, entry.vulnerable.flaw);
      const fix = locate(root, entry.fixed.fix);
      expect(flaw.file).toContain("/vulnerable/");
      expect(fix.file).toContain("/fixed/");
      expect(flaw.excerpt).toContain("FLAW");
    });
  }

  it("rejects a missing or ambiguous anchor", () => {
    const file = CATALOG[0]!.vulnerable.flaw.file;
    expect(() => locate(root, { file, text: "no such text anywhere", after: 0 })).toThrow(/found 0 times/);
    expect(() => locate(root, { file, text: "use ", after: 0 })).toThrow(/expected 1/);
  });
});

describe("security report", () => {
  it("reports every lab case: confirmed, then rejected by its fix", () => {
    expect(report.findings.map((f) => f.id)).toEqual(CATALOG.map((e) => e.id));
    for (const f of report.findings) {
      expect(f.regression).toMatchObject({ original: "Confirmed", fixed: "Rejected", honestPathStillWorks: true });
      expect(f.regression.regressions).toEqual([]);
      expect(f.evidence.original.attackTxs.length).toBeGreaterThan(0);
      expect(f.identification.sourceSha256).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(report.summary).toMatchObject({ confirmed: 4, fixedRejected: 4 });
  });

  it("lists the vesting audit, all rejected", () => {
    expect(report.audit.length).toBe(report.summary.auditTotal);
    expect(report.summary.auditRejected).toBe(report.summary.auditTotal);
  });

  it("flags a fix that lets the attack through", () => {
    const broken: RawRun = {
      ...run,
      results: run.results.map((r) =>
        r.id === "double-satisfaction" && r.variant === "fixed" ? { ...r, verdict: "Confirmed" } : r,
      ),
    };
    const f = buildReport({ root, run: broken, sourceCommit: "test" }).findings.find(
      (x) => x.id === "double-satisfaction",
    )!;
    expect(f.regression.regressions).toEqual(["The fix did not reject the attack: Confirmed."]);
  });

  it("renders every section of each finding", () => {
    const md = renderMarkdown(report);
    for (const heading of [
      "### Identification",
      "### Vulnerability",
      "### Reproducible attack",
      "### Impact",
      "### Evidence",
      "### Possible fix",
      "### Regression testing",
    ]) {
      expect(md.split(heading).length - 1).toBe(report.findings.length);
    }
  });
});
