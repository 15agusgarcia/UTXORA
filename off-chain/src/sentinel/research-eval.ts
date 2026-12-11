// How good is the Researcher? The lab is a labelled set: each vulnerable
// validator has one known flaw (its category and its lines, from the catalog),
// and each fixed one should not be reported for that flaw any more. Scoring is
// deterministic; it only reads Research results and the catalog.

import { CATALOG } from "./catalog.js";
import type { Category } from "./model.js";
import { locate } from "./report.js";
import type { Research } from "./researcher.js";

export type CaseScore = {
  validator: string;
  variant: "vulnerable" | "fixed";
  category: Category;
  /** vulnerable: the flaw was reported in its category, on lines that overlap it. */
  /** fixed: no hypothesis of that category remains. */
  pass: boolean;
  detail: string;
  /** Hypotheses in other categories: not scored, but listed for review. */
  others: string[];
};

export type EvalSummary = {
  detected: string;
  wronglyLocated: string[];
  fixedStillReported: string[];
  cases: CaseScore[];
};

const overlaps = (a: { startLine: number; endLine: number }, b: { startLine: number; endLine: number }) =>
  a.startLine <= b.endLine && b.startLine <= a.endLine;

export function scoreCase(root: string, research: Research): CaseScore | undefined {
  const entry = CATALOG.find(
    (e) => e.vulnerable.validator === research.validator || e.fixed.validator === research.validator,
  );
  if (!entry) return undefined;
  const variant = entry.vulnerable.validator === research.validator ? "vulnerable" : "fixed";
  const same = research.hypotheses.filter((h) => h.category === entry.category);
  const others = research.hypotheses
    .filter((h) => h.category !== entry.category)
    .map((h) => `${h.category} at lines ${h.location.startLine}-${h.location.endLine}`);

  if (variant === "vulnerable") {
    const flaw = locate(root, entry.vulnerable.flaw);
    const hit = same.find((h) => h.location.file === flaw.file && overlaps(h.location, flaw));
    return {
      validator: research.validator,
      variant,
      category: entry.category,
      pass: hit !== undefined,
      detail: hit
        ? `found at lines ${hit.location.startLine}-${hit.location.endLine} (flaw ${flaw.startLine}-${flaw.endLine})`
        : same.length
          ? `reported at lines ${same.map((h) => `${h.location.startLine}-${h.location.endLine}`).join(", ")}, the flaw is ${flaw.startLine}-${flaw.endLine}`
          : "not reported",
      others,
    };
  }
  return {
    validator: research.validator,
    variant,
    category: entry.category,
    pass: same.length === 0,
    detail: same.length
      ? `still reported: ${same.map((h) => h.explanation.split(". ")[0]).join(" / ")}`
      : "not reported",
    others,
  };
}

export function summarize(root: string, results: Research[]): EvalSummary {
  const cases = results.flatMap((r) => scoreCase(root, r) ?? []);
  const vulnerable = cases.filter((c) => c.variant === "vulnerable");
  return {
    detected: `${vulnerable.filter((c) => c.pass).length}/${vulnerable.length}`,
    wronglyLocated: vulnerable.filter((c) => !c.pass && c.detail.startsWith("reported")).map((c) => c.validator),
    fixedStillReported: cases.filter((c) => c.variant === "fixed" && !c.pass).map((c) => c.validator),
    cases,
  };
}
