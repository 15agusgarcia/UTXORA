// Run the attack library again against a contract and compare each verdict
// with what the case says it must be. A case that no longer gets its verdict
// is a regression: an attack that was rejected and now works, or an honest
// control that stopped working. A case that could not run is reported, never
// counted as passed.

import type { AttackCase } from "./attack-library.js";
import type { Verdict } from "./model.js";

export type Got = Verdict | "Skipped";
export type CaseRun = {
  id: string;
  title: string;
  target: string;
  expected: Record<string, string>;
  got: Record<string, Got>;
  /** pass: every verdict as expected. regression: a verdict differs. error: it did not run to a verdict. skipped: not run here. */
  status: "pass" | "regression" | "error" | "skipped";
  observed: string;
};

/** What a run's verdicts mean for one case. */
export function judge(expected: Record<string, string>, got: Record<string, Got>): CaseRun["status"] {
  const kinds = Object.keys(expected);
  if (kinds.every((k) => got[k] === "Skipped")) return "skipped";
  if (kinds.some((k) => got[k] === "Execution Error" || got[k] === "Skipped")) return "error";
  return kinds.every((k) => got[k] === expected[k]) ? "pass" : "regression";
}

export type Runner = (c: AttackCase) => Promise<{ got: Record<string, Got>; observed: string }>;

export async function regress(cases: AttackCase[], run: Runner): Promise<CaseRun[]> {
  const out: CaseRun[] = [];
  for (const c of cases) {
    const expected = c.expect as Record<string, string>;
    let result: Awaited<ReturnType<Runner>>;
    try {
      result = await run(c);
    } catch (error) {
      result = {
        got: Object.fromEntries(Object.keys(expected).map((k) => [k, "Execution Error" as Got])),
        observed: error instanceof Error ? error.message : String(error),
      };
    }
    out.push({
      id: c.id,
      title: c.title,
      target: c.target.kind === "vesting" ? "vesting" : `lab/${c.target.validator}`,
      expected,
      got: result.got,
      status: judge(expected, result.got),
      observed: result.observed,
    });
  }
  return out;
}
