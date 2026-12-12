// Security Center pages built from what Sentinel's agents actually produced
// (reports/sentinel/agents). Nothing here is invented: when a piece has not
// been built yet, the page says so.

import run from "../../reports/sentinel/agents/run.json";
import report from "../../reports/sentinel/agents/security-report.json";
import { useState } from "react";

import { BarList, ChartGrid } from "./Charts.js";
import { Fixes } from "./Fixes.js";
import { Icon } from "./Icon.js";
import { NodeEvaluation } from "./NodeEvaluation.js";
import { useT } from "./i18n.js";

const SEVERITY: Record<string, string> = { critical: "bad", high: "warn", medium: "warn", low: "good" };

type Finding = (typeof report.findings)[number];

export const AGENTS = [
  {
    n: 1,
    icon: "researcher",
    name: "Vulnerability Researcher",
    ai: true,
    what: "Reads the validator's source and proposes where it could be broken. It works blind: it is not told the known flaws.",
  },
  {
    n: 2,
    icon: "generator",
    name: "Attack Generator",
    ai: true,
    what: "Turns each hypothesis into a concrete attack: the transactions an attacker would build.",
  },
  {
    n: 3,
    icon: "builder",
    name: "Transaction Builder",
    ai: false,
    what: "Builds those transactions and runs them against the real validator, next to an honest control. No AI runs here, so the verdict cannot be argued.",
  },
  {
    n: 4,
    icon: "verifier",
    name: "Security Verifier",
    ai: true,
    what: "Reviews each verdict and can only make it more cautious, never raise it, when the evidence does not hold up.",
  },
  {
    n: 5,
    icon: "remediation",
    name: "Remediation & Regression",
    ai: true,
    what: "Proposes a patch, then runs every attack again to prove it is rejected and that honest use still works.",
  },
] as const;

// What each agent did in the last run, counted from the run's own record.
function lastRun() {
  const r = run as any;
  const sum = (xs: any[], f: (x: any) => number) => xs.reduce((n, x) => n + f(x), 0);
  return {
    1: { validators: r.research.length, hypotheses: sum(r.research, (x) => x.hypotheses?.length ?? 0) },
    2: { plans: sum(r.generations, (x) => x.plans.length) },
    3: { executed: r.attempts.length },
    4: { lowered: r.attempts.filter((a: any) => a.executed.vulnerable.verdict !== a.final.vulnerable.verdict).length },
    5: { patches: r.remediations.length, findings: sum(r.remediations, (x) => x.findings.length) },
  };
}

export function Engine() {
  const tr = useT();
  const last = lastRun();
  const confirmed = (run as any).attempts.filter((a: any) => a.final.vulnerable.verdict === "Confirmed").length;
  const did: Record<number, string> = {
    1: tr("{validators} validators studied, {hypotheses} hypotheses proposed.", last[1]),
    2: tr("{plans} attack plans written.", last[2]),
    3: tr("{executed} attacks executed.", last[3]),
    4: tr("{lowered} verdicts made more cautious.", last[4]),
    5: tr("{patches} patches proposed for {findings} findings.", last[5]),
  };
  return (
    <>
      <p className="muted">
        {tr("Five specialised agents audit the contracts in sequence, coordinated by an Orchestrator. Each one's output is the next one's input, and every verdict comes from running the attack, never from an agent's opinion.")}
      </p>

      <section className="orchestrator">
        <span className="agent-icon"><Icon name="orchestrator" size={22} /></span>
        <div>
          <strong>{tr("Orchestrator")}</strong>
          <span className="muted">
            {tr("Runs the five agents in order and passes structured data, never free text, from one to the next. It never judges a contract itself. A stage that fails is recorded, and never stops the run.")}
          </span>
        </div>
      </section>

      <ol className="agents">
        {AGENTS.map((a) => (
          <li key={a.n}>
            <div className="agent-head">
              <span className="agent-icon"><Icon name={a.icon} size={22} /></span>
              <div>
                <div className="agent-n">{tr("Agent {n}", { n: a.n })}</div>
                <strong>{tr(a.name)}</strong>
              </div>
              <span className={`badge ${a.ai ? "role" : ""}`}>{a.ai ? "AI" : tr("Deterministic")}</span>
            </div>
            <p className="muted">{tr(a.what)}</p>
            <p className="agent-did">{did[a.n]}</p>
          </li>
        ))}
      </ol>

      <BarList
        title={tr("From hypothesis to fix")}
        bars={[
          { label: tr("Hypotheses"), value: last[1].hypotheses },
          { label: tr("Attack plans"), value: last[2].plans },
          { label: tr("Executed"), value: last[3].executed },
          { label: tr("Confirmed on chain"), value: confirmed, note: tr("Attacks that broke the invariant") },
          { label: tr("Fixes verified"), value: report.findings.filter((f) => f.regression.fixed === "Rejected").length },
        ]}
      />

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
      <p className="muted">
        {tr("Last run")}: {new Date(run.startedAt).toLocaleString()} → {new Date(run.finishedAt).toLocaleString()} · {run.engine}
      </p>
    </>
  );
}

function FindingCard({ f }: { f: Finding }) {
  const tr = useT();
  const level = f.severity.level;
  return (
    <article>
      <p>
        <span className={`verdict ${SEVERITY[level] ?? ""}`}>{level}</span>{" "}
        <span className="verdict warn" title={tr("A practice contract, vulnerable on purpose. Not your vesting.")}>{tr("Lab")}</span>{" "}
        <code>{f.identification.validator.replace("vulnerable/", "")}</code> <strong>{f.title}</strong>
      </p>
      <p className="muted">{f.impact.consequences}</p>
      <p className="credits">
        <span><Icon name="researcher" size={14} /> {tr("Found by")} {tr("Vulnerability Researcher")}</span>
        <span><Icon name="verifier" size={14} /> {tr("Verified by")} {tr("Security Verifier")}</span>
        <span><Icon name="remediation" size={14} /> {tr("Fix by")} {tr("Remediation & Regression")}</span>
      </p>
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

type Page = "summary" | "findings" | "fixes" | "other" | "contract";
const PAGES: { id: Page; title: string }[] = [
  { id: "summary", title: "Summary" },
  { id: "findings", title: "Findings" },
  { id: "fixes", title: "Corrected code" },
  { id: "other", title: "Other lab attacks" },
  { id: "contract", title: "Your contract" },
];

export function Reports() {
  const tr = useT();
  const [page, setPage] = useState<Page>("summary");
  const count = (l: string) => report.findings.filter((f) => f.severity.level === l).length;
  return (
    <>
      <div className="subnav" role="tablist">
        {PAGES.map((p) => (
          <button key={p.id} role="tab" aria-selected={page === p.id} onClick={() => setPage(p.id)}>
            {tr(p.title)}
          </button>
        ))}
      </div>

      {page === "summary" && (
        <>
          <section>
            <h3>{tr("What is being attacked")}</h3>
            <article>
              <p>
                <span className="verdict warn">{tr("Lab")}</span> <strong>{tr("Practice contracts, vulnerable on purpose")}</strong>
              </p>
              <p className="muted">
                {tr("Four small contracts built with known flaws, each with a fixed twin. Sentinel's agents attack them on a local devnet to prove they find real flaws and that the fixes work. The findings and charts below come from these. They are not about your vesting.")}
              </p>
            </article>
            <article>
              <p>
                <span className="verdict good">{tr("Your contract")}</span> <strong>{tr("UTXORA vesting, deployed on Preprod")}</strong>
              </p>
              <p className="muted">
                {tr("The real contract. It is attacked in the Your contract page, where a Preprod node judges each attack. Every attack should be rejected: a Confirmed one would be a bug in UTXORA.")}
              </p>
            </article>
          </section>
          <h3>{tr("Lab results")}</h3>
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
          <ChartGrid>
            <BarList
              title={tr("Findings by severity")}
              bars={[
                { label: "Critical", value: count("critical"), color: "var(--critical)" },
                { label: "High", value: count("high"), color: "var(--high)" },
              ]}
            />
            <BarList
              title={tr("Findings by category")}
              bars={Object.entries(
                report.findings.reduce<Record<string, number>>((m, f) => ({ ...m, [f.category]: (m[f.category] ?? 0) + 1 }), {}),
              )
                .sort((a, b) => b[1] - a[1])
                .map(([label, value]) => ({ label, value }))}
            />
          </ChartGrid>
          <p className="muted">
            {tr("Generated")} {new Date(report.generatedAt).toLocaleString()} · commit <code>{report.sourceCommit.slice(0, 8)}</code>.{" "}
            {tr("Reproduce")}: <code>{report.reproduce.join(" → ")}</code>
          </p>
          {report.notes.map((n: string) => (
            <p key={n} className="muted">{n}</p>
          ))}
        </>
      )}

      {page === "findings" && (
        <section>
          <h3>{tr("Findings")}</h3>
          <p className="muted">
            {tr("Every finding here is in a Lab contract, vulnerable on purpose, and not in your vesting. Your contract is in the Your contract page.")}
          </p>
          {report.findings.map((f) => (
            <FindingCard key={f.id} f={f} />
          ))}
        </section>
      )}

      {page === "fixes" && <Fixes />}

      {page === "other" && (
        <section>
          <h3>{tr("Other lab attacks")}</h3>
          <p className="muted">
            {tr("Lab attacks that did not become a confirmed finding, with the verdict after the Security Verifier.")}
          </p>
          {report.audit.map((a) => (
            <article key={a.id}>
              <p>
                <span className="verdict warn">{a.execution.verdict}</span> <span className="verdict warn">{tr("Lab")}</span> <strong>{a.title}</strong>
              </p>
              <p className="muted">{a.execution.observed}</p>
            </article>
          ))}
        </section>
      )}

      {page === "contract" && <NodeEvaluation />}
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
