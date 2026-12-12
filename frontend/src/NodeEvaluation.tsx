// The attacks judged by a Preprod node, through Ogmios (Demeter), next to
// Mesh's local evaluator. Read from reports/sentinel/preprod-results.json
// (`just -f off-chain/Justfile sentinel-preprod <payer>`). Nothing was signed
// or submitted: the attacked positions are hypothetical UTxOs.

import preprod from "../../reports/sentinel/preprod-results.json";
import { useT } from "./i18n.js";

const GOOD = ["Rejected", "Control OK"];

export function NodeEvaluation() {
  const tr = useT();
  const ok = preprod.results.filter((r) => GOOD.includes(r.verdict)).length;
  return (
    <section>
      <h3>
        {tr("Your contract: node evaluation on Preprod")} <span className="verdict good">{tr("Your contract")}</span>
      </h3>
      <p className="muted">
        {tr("Each attack is judged twice: by Mesh's local evaluator and by a Preprod node through Ogmios. Nothing is signed or submitted, and no funds are locked.")}
      </p>
      <p>
        <span className={`verdict ${ok === preprod.results.length ? "good" : "warn"}`}>
          {ok}/{preprod.results.length}
        </span>{" "}
        {tr("as expected, with both evaluators agreeing")}
      </p>
      {preprod.results.map((r) => (
        <article key={r.id}>
          <p>
            <span className={`verdict ${GOOD.includes(r.verdict) ? "good" : "warn"}`}>{r.verdict}</span> <strong>{r.title}</strong>
          </p>
          <p className="muted">
            {tr("Local")}: {r.local.result} · {tr("Node")}: {r.node.result}
          </p>
        </article>
      ))}
      <p className="muted">
        {tr("Generated")} {new Date(preprod.executedAt).toLocaleString()} · {tr("protocol")}{" "}
        {preprod.protocolPaused ? tr("paused") : tr("live")}. {tr("Reproduce")}: <code>just -f off-chain/Justfile sentinel-preprod &lt;payer&gt;</code>
      </p>
    </section>
  );
}
