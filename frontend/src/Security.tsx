// The evidence of the last Sentinel run (reports/sentinel/lab-results.json).

import report from "../../reports/sentinel/lab-results.json";

const LABELS: Record<string, string> = {
  vulnerable: "Vulnerable lab validator",
  fixed: "Fixed lab validator",
  utxora: "UTXORA vesting",
};

const tone = (verdict: string) => (verdict === "Confirmed" ? "bad" : verdict === "Rejected" ? "good" : "warn");

export function Security() {
  const count = (v: string) => report.results.filter((r) => r.verdict === v).length;
  const confirmed = count("Confirmed");
  const rejected = count("Rejected");
  const other = report.results.length - confirmed - rejected;
  const total = report.results.length || 1;
  const utxora = report.results.filter((r) => r.variant === "utxora");
  const utxoraBroken = utxora.filter((r) => r.verdict === "Confirmed").length;

  return (
    <>
      <p className="muted">
        Sentinel plays the attacker: it tries to steal or lock funds from the contract. If an attack works, the
        contract has a flaw ("Confirmed"). If the contract refuses it, that rule holds ("Rejected").
      </p>
      <div className="stats">
        <div className="stat">
          <div className="label">Attacks run</div>
          <div className="value">{report.results.length}</div>
        </div>
        <div className="stat">
          <div className="label">Broke the invariant</div>
          <div className={`value ${confirmed ? "bad" : ""}`}>{confirmed}</div>
        </div>
        <div className="stat">
          <div className="label">Refused by the validator</div>
          <div className="value ok">{rejected}</div>
        </div>
        <div className="stat">
          <div className="label">UTXORA vesting</div>
          <div className={`value ${utxoraBroken ? "bad" : "ok"}`}>
            {utxoraBroken ? `${utxoraBroken} broken` : "Held"}
          </div>
        </div>
      </div>

      <section>
        <h3>Results</h3>
        <div className="bar" role="img" aria-label={`${confirmed} confirmed, ${rejected} rejected, ${other} other`}>
          <span style={{ width: `${(confirmed / total) * 100}%`, background: "var(--critical)" }} />
          <span style={{ width: `${(rejected / total) * 100}%`, background: "var(--success)" }} />
          <span style={{ width: `${(other / total) * 100}%`, background: "var(--high)" }} />
        </div>
        <div className="legend">
          <span><i style={{ background: "var(--critical)" }} />Confirmed {confirmed}</span>
          <span><i style={{ background: "var(--success)" }} />Rejected {rejected}</span>
          <span><i style={{ background: "var(--high)" }} />Other {other}</span>
        </div>
        <p className="muted" style={{ marginTop: 12 }}>
          Executed {new Date(report.executedAt).toLocaleString()} on a {report.environment}. Confirmed: the attack ran
          and broke the invariant on chain. Rejected: the validator refused it ({report.evaluator}). These results
          cover these attacks only; they are not an audit.
        </p>
      </section>

      <section>
        <h3>Attacks</h3>
        {report.results.map((r) => (
          <article key={`${r.id}-${r.variant}`}>
            <p>
              <span className={`verdict ${tone(r.verdict)}`}>{r.verdict}</span> <strong>{r.title}</strong>
              <span className="muted"> · {LABELS[r.variant] ?? r.variant}</span>
            </p>
            <p className="muted">{r.expected}</p>
            <details>
              <summary>Evidence</summary>
              <pre>{[r.observed, `script ${r.scriptHash}`, ...r.attackTxs.map((t) => `attack tx ${t}`)].join("\n")}</pre>
            </details>
          </article>
        ))}
      </section>
    </>
  );
}
