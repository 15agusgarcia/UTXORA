// The evidence of the last Sentinel run (reports/sentinel/lab-results.json).

import report from "../../reports/sentinel/lab-results.json";

const LABELS: Record<string, string> = {
  vulnerable: "Vulnerable lab validator",
  fixed: "Fixed lab validator",
  utxora: "UTXORA vesting",
};

export function Security() {
  return (
    <section>
      <h2>Sentinel report</h2>
      <p>
        Executed {new Date(report.executedAt).toLocaleString()} on a {report.environment}. Confirmed: the
        attack ran and broke the invariant on chain. Rejected: the validator refused it ({report.evaluator}).
        These results cover these attacks only; they are not an audit.
      </p>
      {report.results.map((r) => (
        <article key={`${r.id}-${r.variant}`}>
          <p>
            <span className={`verdict ${r.verdict === "Confirmed" ? "bad" : r.verdict === "Rejected" ? "good" : ""}`}>
              {r.verdict}
            </span>{" "}
            <strong>{r.title}</strong>, {LABELS[r.variant] ?? r.variant}
          </p>
          <p>{r.expected}</p>
          <details>
            <summary>Evidence</summary>
            <pre>{[r.observed, `script ${r.scriptHash}`, ...r.attackTxs.map((t) => `attack tx ${t}`)].join("\n")}</pre>
          </details>
        </article>
      ))}
    </section>
  );
}
