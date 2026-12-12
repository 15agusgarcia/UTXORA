// Security Center pages built from what Sentinel's agents actually produced
// (reports/sentinel/agents). Nothing here is invented: when a piece has not
// been built yet, the page says so.

import run from "../../reports/sentinel/agents/run.json";
import report from "../../reports/sentinel/agents/security-report.json";
import { useT } from "./i18n.js";

const SEVERITY: Record<string, string> = { critical: "bad", high: "warn", medium: "warn", low: "good" };

type Finding = (typeof report.findings)[number];

export function Engine() {
  const tr = useT();
  const agents = [
    ["1. Researcher", "Reads the validator's source and proposes where it could be broken. It works blind: it is not told the known flaws."],
    ["2. Attack Generator", "Turns each hypothesis into a concrete attack: the transactions an attacker would build."],
    ["3. Executor", "Runs the attack against the real validator, next to an honest control transaction."],
    ["4. Security Verifier", "Reviews each verdict and lowers it when the evidence does not hold up."],
    ["5. Remediation", "Proposes a patch, then runs the attack again to prove it is rejected and honest use still works."],
  ];
  return (
    <>
      <p className="muted">
        {tr("Several specialised AI agents audit the contracts in sequence. Each one's output is the next one's input, and every verdict comes from running the attack, never from the agent's opinion.")}
      </p>
      <div className="stats">
        <div className="stat">
          <div className="label">{tr("Model")}</div>
          <div className="value small">{run.model}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("Findings")}</div>
          <div className="value">{report.findings.length}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("Fixes verified")}</div>
          <div className="value ok">
            {report.findings.filter((f) => f.regression.fixed === "Rejected").length}/{report.findings.length}
          </div>
        </div>
        <div className="stat">
          <div className="label">{tr("Blind run")}</div>
          <div className="value">{run.blind ? tr("Yes") : tr("No")}</div>
        </div>
      </div>
      <section>
        <h3>{tr("The pipeline")}</h3>
        <ol className="steps pipeline">
          {agents.map(([name, what]) => (
            <li key={name} className="current">
              <strong>{tr(name)}</strong>
              <span>{tr(what)}</span>
            </li>
          ))}
        </ol>
        <p className="muted">
          {tr("Last run")}: {new Date(run.startedAt).toLocaleString()} → {new Date(run.finishedAt).toLocaleString()} ·{" "}
          {run.engine}
        </p>
      </section>
    </>
  );
}

function FindingCard({ f }: { f: Finding }) {
  const tr = useT();
  const level = f.severity.level;
  return (
    <article>
      <p>
        <span className={`verdict ${SEVERITY[level] ?? ""}`}>{level}</span> <strong>{f.title}</strong>
      </p>
      <p className="muted">{f.impact.consequences}</p>
      <details>
        <summary>{tr("Details")}</summary>
        <dl>
          <dt>{tr("Validator")}</dt>
          <dd><code>{f.identification.validator}</code></dd>
          <dt>{tr("Script hash")}</dt>
          <dd><code>{f.identification.scriptHash}</code></dd>
          <dt>{tr("Assets at risk")}</dt>
          <dd>{f.impact.assetsAtRisk}</dd>
          <dt>{tr("Why it happens")}</dt>
          <dd>{f.remediation.cause}</dd>
          <dt>{tr("Severity")}</dt>
          <dd>{f.severity.justification}</dd>
        </dl>
        <h4>{tr("Evidence")}</h4>
        <p>
          <span className="verdict bad">{f.evidence.original.verdict}</span>{" "}
          <span className="muted">{tr("original validator")}</span>
        </p>
        <pre>{[f.evidence.original.observed, ...f.evidence.original.attackTxs.map((t: string) => `attack tx ${t}`)].join("\n")}</pre>
        <p>
          <span className={`verdict ${f.evidence.fixed.verdict === "Rejected" ? "good" : "warn"}`}>{f.evidence.fixed.verdict}</span>{" "}
          <span className="muted">{tr("with the proposed fix")}</span>
        </p>
        <h4>{tr("Proposed solution")}</h4>
        <ul>
          {f.remediation.changes.map((c: string) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
        <p className="muted">
          {tr("Honest use still works")}: {f.regression.honestPathStillWorks ? tr("Yes") : tr("No")} ·{" "}
          {tr("Regressions")}: {f.regression.regressions.length}
        </p>
      </details>
    </article>
  );
}

export function Reports() {
  const tr = useT();
  const count = (l: string) => report.findings.filter((f) => f.severity.level === l).length;
  return (
    <>
      <div className="stats">
        <div className="stat">
          <div className="label">{tr("Findings")}</div>
          <div className="value">{report.findings.length}</div>
        </div>
        <div className="stat">
          <div className="label">Critical</div>
          <div className={`value ${count("critical") ? "bad" : ""}`}>{count("critical")}</div>
        </div>
        <div className="stat">
          <div className="label">High</div>
          <div className={`value ${count("high") ? "warn" : ""}`}>{count("high")}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("Fixes verified")}</div>
          <div className="value ok">
            {report.findings.filter((f) => f.regression.fixed === "Rejected").length}/{report.findings.length}
          </div>
        </div>
      </div>
      <section>
        <h3>{tr("Findings")}</h3>
        {report.findings.map((f) => (
          <FindingCard key={f.id} f={f} />
        ))}
      </section>
      <section>
        <h3>{tr("Other attacks")}</h3>
        <p className="muted">
          {tr("Attacks that did not become a confirmed finding, with the verdict after the Security Verifier.")}
        </p>
        {report.audit.map((a) => (
          <article key={a.id}>
            <p>
              <span className="verdict warn">{a.execution.verdict}</span> <strong>{a.title}</strong>
            </p>
            <p className="muted">{a.execution.observed}</p>
          </article>
        ))}
      </section>
      <p className="muted">
        {tr("Generated")} {new Date(report.generatedAt).toLocaleString()} · commit <code>{report.sourceCommit.slice(0, 8)}</code>.{" "}
        {tr("Reproduce")}: <code>{report.reproduce.join(" → ")}</code>
      </p>
      {report.notes.map((n: string) => (
        <p key={n} className="muted">{n}</p>
      ))}
    </>
  );
}

export function GateInfo() {
  const tr = useT();
  const rules = [
    "The protocol is not paused (claim and cancel)",
    "The state UTxO is the real one, not a copy",
    "The lock is what was asked for",
    "Signed by the beneficiary (claim) or the locker (cancel)",
    "Funds go only to your wallet and the script",
    "Your balance changes as expected",
    "The fee is reasonable",
    "A Preprod node evaluates the scripts",
  ];
  return (
    <>
      <p className="muted">
        {tr("The Security Gate is a second line of defence that runs in your browser. Before your wallet is asked to sign, it reads the transaction and checks these rules. If one fails, the transaction never reaches your wallet.")}
      </p>
      <section>
        <h3>{tr("What it checks")}</h3>
        <ul className="plain">
          {rules.map((r) => (
            <li key={r}>✓ {tr(r)}</li>
          ))}
        </ul>
        <p className="muted">{tr("You see its verdict in Vesting every time you lock, claim or cancel.")}</p>
      </section>
    </>
  );
}

export function Soon({ title, what }: { title: string; what: string }) {
  const tr = useT();
  return (
    <section>
      <h3>
        {tr(title)} <span className="verdict warn">{tr("In progress")}</span>
      </h3>
      <p className="muted">{tr(what)}</p>
    </section>
  );
}
