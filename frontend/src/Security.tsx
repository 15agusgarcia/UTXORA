// The evidence of the last Sentinel run (reports/sentinel/lab-results.json).

import { StackedBars } from "./Charts.js";
import { useT } from "./i18n.js";
import report from "../../reports/sentinel/lab-results.json";

const LABELS: Record<string, string> = {
  vulnerable: "Vulnerable lab validator",
  fixed: "Fixed lab validator",
  utxora: "UTXORA vesting",
};

const tone = (verdict: string) => (verdict === "Confirmed" ? "bad" : verdict === "Rejected" ? "good" : "warn");

export function Security() {
  const tr = useT();
  const count = (v: string) => report.results.filter((r) => r.verdict === v).length;
  const confirmed = count("Confirmed");
  const rejected = count("Rejected");
  const utxora = report.results.filter((r) => r.variant === "utxora");
  const utxoraBroken = utxora.filter((r) => r.verdict === "Confirmed").length;

  return (
    <>
      <p className="muted">
        {tr("Sentinel plays the attacker: it tries to steal or lock funds from the contract. If an attack works, the contract has a flaw (\"Confirmed\"). If the contract refuses it, that rule holds (\"Rejected\").")}
      </p>
      <div className="stats">
        <div className="stat">
          <div className="label">{tr("Attacks run")}</div>
          <div className="value">{report.results.length}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("Broke the invariant")}</div>
          <div className={`value ${confirmed ? "bad" : ""}`}>{confirmed}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("Refused by the validator")}</div>
          <div className="value ok">{rejected}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("UTXORA vesting")}</div>
          <div className={`value ${utxoraBroken ? "bad" : "ok"}`}>
            {utxoraBroken ? tr("{n} broken", { n: utxoraBroken }) : tr("Held")}
          </div>
        </div>
      </div>

      <section>
        <h3>{tr("Results")}</h3>
        <StackedBars
          title={tr("Verdicts by validator")}
          legend={[
            { label: tr("Confirmed"), value: 0, color: "var(--critical)" },
            { label: tr("Rejected"), value: 0, color: "var(--success)" },
            { label: tr("Other"), value: 0, color: "var(--high)" },
          ]}
          rows={(["vulnerable", "fixed", "utxora"] as const).map((variant) => {
            const of = report.results.filter((r) => r.variant === variant);
            const n = (v: string) => of.filter((r) => r.verdict === v).length;
            return {
              label: tr(LABELS[variant]!),
              segments: [
                { label: tr("Confirmed"), value: n("Confirmed"), color: "var(--critical)" },
                { label: tr("Rejected"), value: n("Rejected"), color: "var(--success)" },
                { label: tr("Other"), value: of.length - n("Confirmed") - n("Rejected"), color: "var(--high)" },
              ],
            };
          })}
        />
        <p className="muted" style={{ marginTop: 12 }}>
          {tr(
            "Executed {date} on a {env}. Confirmed: the attack ran and broke the invariant on chain. Rejected: the validator refused it ({evaluator}). These results cover these attacks only; they are not an audit.",
            { date: new Date(report.executedAt).toLocaleString(), env: report.environment, evaluator: report.evaluator },
          )}
        </p>
      </section>

      <section>
        <h3>{tr("Attacks")}</h3>
        {report.results.map((r) => (
          <article key={`${r.id}-${r.variant}`}>
            <p>
              <span className={`verdict ${tone(r.verdict)}`}>{r.verdict}</span> <strong>{r.title}</strong>
              <span className="muted"> · {tr(LABELS[r.variant] ?? r.variant)}</span>
            </p>
            <p className="muted">{r.expected}</p>
            <details>
              <summary>{tr("Evidence")}</summary>
              <pre>{[r.observed, `script ${r.scriptHash}`, ...r.attackTxs.map((t) => `attack tx ${t}`)].join("\n")}</pre>
            </details>
          </article>
        ))}
      </section>
    </>
  );
}
