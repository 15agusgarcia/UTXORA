// The idea of the project in plain words: what UTXORA is, where each part
// lives, and (folded away) an example, the roles and what to type in the form.

import { Icon, type IconName } from "./Icon.js";
import { useT } from "./i18n.js";
import { AGENTS } from "./SecurityCenter.js";

const SECURITY = [
  ["engine", "engine", "AI Security Engine", "AI agents attack the contract and prove each finding by running it."],
  ["simulator", "simulator", "Attack Simulator", "Attacks as real transactions: did the validator accept or reject them?"],
  ["reports", "reports", "Security Reports", "Findings with severity, evidence and a fix that is verified by running it again."],
  ["scan", "import", "Scan a Repository", "Paste a GitHub link and Sentinel reads its Aiken validators for suspicious spots."],
  ["library", "library", "Attack Library", "Every attack UTXORA knows, replayed on each new version so a fixed flaw cannot come back."],
  ["gate", "gate", "Security Gate", "Checks every transaction against the rules before your wallet signs it."],
  ["certificates", "certificates", "Audit Certificates", "A signed record of the audit. Its hash can be recorded on Cardano."],
  ["provenance", "provenance", "Script Verification", "Proof that the audited code is the script that is deployed."],
  ["monitoring", "monitoring", "Sentinel Monitoring", "Watches the live contract and raises an alert when a rule breaks."],
] as const;

export function Overview({ onGo }: { onGo: (tab: string) => void }) {
  const tr = useT();
  return (
    <>
      <div className="hero">
        <img src={`${import.meta.env.BASE_URL}hero.jpg`} alt="" />
      </div>

      <section>
        <h3>{tr("What is UTXORA?")}</h3>
        <p>
          {tr("A continuous security platform for Cardano smart contracts. Instead of auditing a contract once, UTXORA keeps attacking it, verifies the result and watches it once it is live.")}
        </p>
        <p className="muted">
          {tr("It comes with a working example so you can see all of it in action: a vesting contract, which locks money for someone and releases it little by little, like a salary or a grant paid over time.")}
        </p>
      </section>

      <section>
        <h3>{tr("A team of AI agents")}</h3>
        <p className="muted">
          {tr("Five agents work in sequence, coordinated by an Orchestrator. One finds weaknesses, one attacks, one runs the attack for real, one checks the evidence and one proposes the fix.")}
        </p>
        <ol className="agent-strip">
          {AGENTS.map((a) => (
            <li key={a.n}>
              <span className="agent-icon"><Icon name={a.icon} size={20} /></span>
              <span className="agent-n">{tr("Agent {n}", { n: a.n })}</span>
              <strong>{tr(a.name)}</strong>
            </li>
          ))}
        </ol>
        <button className="link" onClick={() => onGo("engine")}>{tr("Meet the agents →")}</button>
      </section>

      <div className="split">
        <section className="ops">
          <div>
            <h3>{tr("Operations")}</h3>
            <p className="muted">{tr("Use the example contract: lock tADA for someone, and let them claim it as it vests.")}</p>
          </div>
          <button className="primary" onClick={() => onGo("vesting")}>
            {tr("Start with Vesting →")}
          </button>
        </section>
        <section>
          <h3>{tr("Security Center")}</h3>
          <ul className="plain links">
            {SECURITY.map(([id, icon, title, what]) => (
              <li key={id}>
                <button className="link" onClick={() => onGo(id)}><Icon name={icon as IconName} size={16} />{tr(title)}</button>
                <span className="muted">{tr(what)}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>

      <section>
        <details>
          <summary>{tr("An example")}</summary>
          <p>{tr("Ana wants to give Bruno 100 tADA, paid over 60 minutes.")}</p>
          <ol className="story">
            <li>{tr("Ana locks 100 tADA in the contract and names Bruno as the beneficiary.")}</li>
            <li>{tr("After 30 minutes, 50 tADA have vested. Bruno can claim them.")}</li>
            <li>{tr("After 60 minutes, all 100 are his. Whatever he has not claimed stays available to him.")}</li>
            <li>{tr("If Bruno never shows up, Ana can take back what is left once the recovery time has passed, so the money is never lost.")}</li>
          </ol>
        </details>
      </section>

      <section>
        <details>
          <summary>{tr("Who does what")}</summary>
          <dl className="roles">
            <dt>{tr("Locker")}</dt>
            <dd>{tr("The person who locks the funds (Ana). Can recover what is left after the recovery time.")}</dd>
            <dt>{tr("Beneficiary")}</dt>
            <dd>{tr("The person who receives them (Bruno). Can claim what has vested.")}</dd>
            <dt>{tr("Administrator")}</dt>
            <dd>{tr("Whoever deployed the protocol. The only one who can pause it, which freezes every claim and cancel.")}</dd>
          </dl>
        </details>
      </section>

      <section>
        <details>
          <summary>{tr("What to enter when you lock funds")}</summary>
          <dl className="roles">
            <dt>{tr("Beneficiary")}</dt>
            <dd>{tr("The address (starts with addr_test1…) of who will receive the funds. Leave it empty to lock for yourself, which is the easiest way to try it.")}</dd>
            <dt>{tr("Amount")}</dt>
            <dd>{tr("How many tADA to lock, at least 2. Try 10. tADA are test coins with no real value.")}</dd>
            <dt>{tr("Vesting time")}</dt>
            <dd>{tr("Minutes until everything is available. With 60, about 1 tADA of every 10 becomes claimable every 6 minutes.")}</dd>
            <dt>{tr("Recovery time")}</dt>
            <dd>{tr("Minutes after the end when the locker can take back anything unclaimed. 1440 is 24 hours. To test a cancel quickly, use 1.")}</dd>
          </dl>
        </details>
      </section>
    </>
  );
}
