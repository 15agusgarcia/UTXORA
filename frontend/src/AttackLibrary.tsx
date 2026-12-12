// The attack library: every attack UTXORA knows, kept as a case that is
// replayed against each new version of a contract. Cases come from
// off-chain/attack-library/*.json and the runs from reports/sentinel/regression.json.

import { useMemo, useState } from "react";

import regression from "../../reports/sentinel/regression.json";
import { BarList } from "./Charts.js";
import { Icon } from "./Icon.js";
import { useT } from "./i18n.js";

type Plan = { description: string; control: unknown[]; setup: unknown[]; attack: unknown[] };
type Case = {
  id: string;
  title: string;
  category?: string;
  invariant: string;
  source: string;
  addedAt: string;
  target: { kind: "vesting" } | { kind: "lab"; validator: string };
  expect: Record<string, string>;
  plan: Plan;
};
type Result = { id: string; status: "pass" | "regression" | "error" | "skipped"; got: Record<string, string>; observed: string };
type Run = {
  ranAt: string;
  commit?: string;
  onChainModified?: boolean;
  vestingScriptHash?: string;
  summary: { pass: number; regression: number; error: number; skipped: number };
  results: Result[];
};

const cases = (Object.values(import.meta.glob("../../off-chain/attack-library/*.json", { eager: true, import: "default" })) as Case[]).sort((a, b) =>
  a.id.localeCompare(b.id),
);
const runs = (regression as unknown as { runs: Run[] }).runs;

const CATEGORY_NAMES: Record<string, string> = {
  "datum-hijacking": "Datum Hijacking",
  "missing-utxo-auth": "Missing UTxO Authentication",
  "double-satisfaction": "Double Satisfaction",
  "unchecked-inputs": "Unchecked Inputs",
};
type State = Result["status"] | "never";
const STATE_LABEL: Record<State, string> = { pass: "Still rejected", regression: "REGRESSION", error: "Could not run", skipped: "Not run last time", never: "Never run" };

/** The latest result of a case in the most recent run that ran it (not skipped). */
function latest(id: string): { state: State; result?: Result; run?: Run } {
  for (let i = runs.length - 1; i >= 0; i--) {
    const result = runs[i]!.results.find((r) => r.id === id);
    if (result && result.status !== "skipped") return { state: result.status, result, run: runs[i] };
  }
  return { state: runs.length ? "skipped" : "never" };
}

const where = (c: Case) => (c.target.kind === "vesting" ? "UTXORA vesting" : `Lab · ${c.target.validator}`);

export function AttackLibrary() {
  const tr = useT();
  const [target, setTarget] = useState<"all" | "vesting" | "lab">("all");
  const [category, setCategory] = useState<string>("all");
  const [selected, setSelected] = useState<string | undefined>();
  const last = runs[runs.length - 1];
  const states = useMemo(() => new Map(cases.map((c) => [c.id, latest(c.id)])), []);
  const shown = cases.filter((c) => (target === "all" || c.target.kind === target) && (category === "all" || c.category === category));
  const categories = [...new Set(cases.map((c) => c.category).filter((c): c is string => Boolean(c)))];
  const count = (s: State) => cases.filter((c) => states.get(c.id)!.state === s).length;

  return (
    <>
      <div className="lib-hero">
        <div className="lib-count">{cases.length}</div>
        <div>
          <h3>{tr("attacks remembered")}</h3>
          <p>{tr("Every attack UTXORA learns is saved as a case. When the contract changes, all of them are replayed, so a flaw that was fixed cannot quietly come back.")}</p>
          <div className="lib-chips">
            <span><strong>{cases.filter((c) => c.target.kind === "vesting").length}</strong> {tr("on your vesting")}</span>
            <span><strong>{cases.filter((c) => c.target.kind === "lab").length}</strong> {tr("from lab findings")}</span>
            <span><strong>{runs.length}</strong> {tr("replay runs")}</span>
            <span className={count("regression") ? "bad" : "good"}>
              <strong>{count("regression")}</strong> {tr("regressions")}
            </span>
          </div>
        </div>
      </div>

      <div className="lib-flow">
        {[
          ["researcher", "An attack is found", "By an agent, by hand, or as a confirmed finding."],
          ["reports", "It is saved as a case", "With the rule it tries to break and the verdict it must get."],
          ["remediation", "It is replayed on every version", "A Preprod node judges it, no deployment needed."],
          ["verifier", "A regression fails the run", "An attack that was rejected and now works is flagged."],
        ].map(([icon, title, what], i) => (
          <div key={title} className="lib-step">
            <span className="n">{i + 1}</span>
            <Icon name={icon as "researcher"} size={20} />
            <strong>{tr(title!)}</strong>
            <span className="muted">{tr(what!)}</span>
          </div>
        ))}
      </div>

      <section>
        <h3>{tr("The memory wall")}</h3>
        <p className="muted">{tr("One tile per attack. Green: it is still rejected by the contract. Click a tile to read the case.")}</p>
        <div className="lib-wall" role="list">
          {cases.map((c) => {
            const s = states.get(c.id)!.state;
            return (
              <button
                key={c.id}
                role="listitem"
                className={`tile ${s} ${c.target.kind}${selected === c.id ? " on" : ""}`}
                title={`${c.title} — ${tr(STATE_LABEL[s])}`}
                onClick={() => {
                  setSelected(c.id);
                  setTarget("all");
                  setCategory("all");
                  setTimeout(() => document.getElementById(`case-${c.id}`)?.scrollIntoView({ behavior: "smooth", block: "center" }), 50);
                }}
              >
                {c.target.kind === "vesting" ? "V" : "L"}
              </button>
            );
          })}
        </div>
        <p className="lib-legend">
          <span className="tile pass vesting" /> {tr("Still rejected")} <span className="tile skipped vesting" /> {tr("Not run last time")}{" "}
          <span className="tile regression vesting" /> {tr("REGRESSION")} · <b>V</b> {tr("your vesting")} · <b>L</b> {tr("lab")}
        </p>
      </section>

      <section>
        <h3>{tr("By category")}</h3>
        <BarList
          title=""
          bars={Object.entries(
            cases.reduce<Record<string, number>>((m, c) => ({ ...m, [c.category ? CATEGORY_NAMES[c.category]! : "Authorization and timing"]: (m[c.category ? CATEGORY_NAMES[c.category]! : "Authorization and timing"] ?? 0) + 1 }), {}),
          ).map(([label, value]) => ({ label: tr(label), value }))}
        />
      </section>

      <section>
        <h3>{tr("The cases")}</h3>
        <div className="subnav" role="tablist">
          {(["all", "vesting", "lab"] as const).map((t) => (
            <button key={t} role="tab" aria-selected={target === t} onClick={() => setTarget(t)}>
              {tr(t === "all" ? "All" : t === "vesting" ? "Your vesting" : "Lab")}
            </button>
          ))}
          <span className="sep" />
          <button role="tab" aria-selected={category === "all"} onClick={() => setCategory("all")}>{tr("Any category")}</button>
          {categories.map((c) => (
            <button key={c} role="tab" aria-selected={category === c} onClick={() => setCategory(c)}>{CATEGORY_NAMES[c]}</button>
          ))}
        </div>
        {shown.length === 0 && <p className="muted">{tr("No case matches this filter.")}</p>}
        {shown.map((c) => {
          const { state, result, run } = states.get(c.id)!;
          return (
            <article key={c.id} id={`case-${c.id}`} className={`lib-case ${state}${selected === c.id ? " on" : ""}`}>
              <p>
                <span className={`verdict ${state === "pass" ? "good" : state === "regression" ? "bad" : "warn"}`}>{tr(STATE_LABEL[state])}</span>{" "}
                <span className={`verdict ${c.target.kind === "vesting" ? "good" : "warn"}`}>{tr(c.target.kind === "vesting" ? "Your contract" : "Lab")}</span>{" "}
                <strong>{c.title}</strong>
              </p>
              <p className="muted">
                <b>{tr("Rule it tries to break")}:</b> {c.invariant}
              </p>
              <details open={selected === c.id}>
                <summary>{tr("Details")}</summary>
                <dl>
                  <dt>{tr("Target")}</dt>
                  <dd>{where(c)}</dd>
                  <dt>{tr("Category")}</dt>
                  <dd>{c.category ? CATEGORY_NAMES[c.category] : tr("Authorization and timing")}</dd>
                  <dt>{tr("The verdict it must get")}</dt>
                  <dd>{Object.entries(c.expect).map(([k, v]) => `${k}: ${v}`).join(" · ")}</dd>
                  <dt>{tr("Origin")}</dt>
                  <dd>{tr(c.source === "finding" ? "A confirmed finding" : c.source === "manual" ? "Written by hand" : "The Researcher agent")} · {c.addedAt}</dd>
                  <dt>{tr("Transactions")}</dt>
                  <dd>
                    {c.plan.control.length} {tr("control")} · {c.plan.setup.length} {tr("setup")} · {c.plan.attack.length} {tr("attack")}
                  </dd>
                  {result && run && (
                    <>
                      <dt>{tr("Last run")}</dt>
                      <dd>
                        {new Date(run.ranAt).toLocaleString()} · {Object.entries(result.got).map(([k, v]) => `${k}: ${v}`).join(" · ")}
                      </dd>
                    </>
                  )}
                </dl>
                <p className="muted">{c.plan.description}</p>
              </details>
            </article>
          );
        })}
      </section>

      <section>
        <h3>{tr("Replay history")}</h3>
        {runs.length === 0 ? (
          <p className="muted">{tr("No replay has been run yet: `just regress`.")}</p>
        ) : (
          <table className="lib-runs">
            <thead>
              <tr>
                <th>{tr("When")}</th>
                <th>{tr("Version")}</th>
                <th>{tr("Passed")}</th>
                <th>{tr("Regressions")}</th>
                <th>{tr("Errors")}</th>
                <th>{tr("Skipped")}</th>
              </tr>
            </thead>
            <tbody>
              {[...runs].reverse().map((r) => (
                <tr key={r.ranAt}>
                  <td>{new Date(r.ranAt).toLocaleString()}</td>
                  <td>
                    <code>{r.commit?.slice(0, 8) ?? "?"}</code>
                    {r.onChainModified ? ` · ${tr("with uncommitted changes")}` : ""}
                  </td>
                  <td className="ok">{r.summary.pass}</td>
                  <td className={r.summary.regression ? "bad" : ""}>{r.summary.regression}</td>
                  <td className={r.summary.error ? "warn" : ""}>{r.summary.error}</td>
                  <td className="muted">{r.summary.skipped}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {last && <p className="muted">{tr("Replay it yourself")}: <code>just -f off-chain/Justfile regress --preprod &lt;payer&gt;</code></p>}
      </section>

      <p className="muted">
        {tr("What this shows: that the attacks UTXORA already knows are still rejected. It does not show that the contract is secure, only that nothing known has come back. Nothing is signed or submitted when a case is replayed.")}
      </p>
    </>
  );
}
