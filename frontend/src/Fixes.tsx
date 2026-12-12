// The corrected code Sentinel's Remediation agent proposed for each flawed lab
// contract, from reports/sentinel/remediation/*.json: the patch, and the proof
// that every attack is rejected after it and that honest use still works.
// These are proposals to review, never applied to the repository.

import { useState } from "react";

import { useT } from "./i18n.js";

type Regression = { title: string; before: string; patched: { verdict: string }[]; outcome: string };
type Remediation = {
  validator: string;
  diff: string;
  built: boolean;
  proposal: { cause: string };
  tests: { before: number; after: number; regressions: string[]; unexpectedlyStillPassing: string[] };
  regression: Regression[];
  summary: { fixesConfirmed: boolean; regressions: string[] };
};

const files = import.meta.glob("../../reports/sentinel/remediation/*.json", { eager: true, import: "default" });
const remediations = Object.values(files) as Remediation[];

/** The remediation for a finding's validator, if the agent made one. */
export const remediationFor = (validator: string) => remediations.find((r) => r.validator === validator);

function Diff({ text }: { text: string }) {
  return (
    <pre className="diff">
      {text.split("\n").map((line, i) => (
        <span key={i} className={line.startsWith("+") && !line.startsWith("+++") ? "add" : line.startsWith("-") && !line.startsWith("---") ? "del" : line.startsWith("@@") ? "hunk" : ""}>
          {line}
          {"\n"}
        </span>
      ))}
    </pre>
  );
}

function Copy({ text }: { text: string }) {
  const tr = useT();
  const [done, setDone] = useState(false);
  return (
    <button
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        } catch {
          // the clipboard can be blocked; the patch is still selectable
        }
      }}
    >
      {done ? tr("Copied") : tr("Copy patch")}
    </button>
  );
}

export function Fixes() {
  const tr = useT();
  const [open, setOpen] = useState(remediations[0]?.validator);
  if (remediations.length === 0) return <p className="muted">{tr("No fixes have been proposed yet.")}</p>;
  const current = remediations.find((r) => r.validator === open) ?? remediations[0]!;
  const fixed = current.regression.filter((r) => r.outcome === "fixed").length;
  return (
    <>
      <p className="muted">
        {tr("Corrected code proposed by the Remediation & Regression agent for each flawed lab contract. They are proposals to review: nothing is applied to the repository. To use one, save it as a file and run `git apply` on it.")}
      </p>
      <div className="subnav" role="tablist">
        {remediations.map((r) => (
          <button key={r.validator} role="tab" aria-selected={r.validator === current.validator} onClick={() => setOpen(r.validator)}>
            {r.validator.replace("vulnerable/", "")}
          </button>
        ))}
      </div>
      <section>
        <h3>
          {current.validator} <span className="verdict warn">{tr("Lab")}</span>
        </h3>
        <p>
          <span className={`verdict ${current.summary.fixesConfirmed && current.built ? "good" : "warn"}`}>
            {current.summary.fixesConfirmed ? tr("Fix verified") : tr("Fix not verified")}
          </span>{" "}
          <span className="muted">
            {tr("{n} of {total} attacks rejected after the fix", { n: fixed, total: current.regression.length })} ·{" "}
            {tr("compiles")}: {current.built ? tr("Yes") : tr("No")} · {tr("tests")}: {current.tests.before}→{current.tests.after} ·{" "}
            {tr("Regressions")}: {current.summary.regressions.length}
          </span>
        </p>
        <h4>{tr("Why it happens")}</h4>
        <p className="muted">{current.proposal.cause}</p>
        <h4>{tr("Corrected code")}</h4>
        <p className="actions">
          <Copy text={current.diff} />
        </p>
        <Diff text={current.diff} />
        <h4>{tr("Each attack, before and after")}</h4>
        <ul className="plain">
          {current.regression.map((r) => (
            <li key={r.title}>
              <span className={`verdict ${r.outcome === "fixed" ? "good" : "warn"}`}>{r.before} → {r.patched.map((p) => p.verdict).join(" / ")}</span> {r.title}
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}
