import { useEffect, useMemo, useState } from "react";

import { CHAIN_SOURCE, connectWallet, createProvider, installedWallets, type Wallet } from "./chain.js";
import { useLang } from "./i18n.js";
import { Icon, type IconName } from "./Icon.js";
import { Overview } from "./Overview.js";
import { Security } from "./Security.js";
import { Monitoring } from "./Monitoring.js";
import { ScriptVerification } from "./ScriptVerification.js";
import { ScanRepo } from "./ScanRepo.js";
import { AttackLibrary } from "./AttackLibrary.js";
import { AuditCertificates } from "./AuditCertificates.js";
import { Engine, GateInfo, Reports, Soon } from "./SecurityCenter.js";
import { Vesting } from "./Vesting.js";

const WALLET_KEY = "utxora.wallet";

// Every page: its group in the sidebar, its title and its one-line purpose.
const TABS = [
  { id: "home", icon: "home", group: "ops", title: "Overview", about: "Lock funds for someone and release them over time, with a contract that defends itself." },
  { id: "vesting", icon: "vault", group: "ops", title: "Vesting", about: "Pausable vesting on Cardano Preprod, checked by the Security Gate." },
  { id: "engine", icon: "engine", group: "sec", title: "AI Security Engine", about: "Audits run by several AI agents that attack the contract and prove their findings." },
  { id: "simulator", icon: "simulator", group: "sec", title: "Attack Simulator", about: "Attacks reproduced as real transactions, and whether the validator accepted them." },
  { id: "gate", icon: "gate", group: "sec", title: "Security Gate", about: "The checks that protect every transaction before you sign it." },
  { id: "reports", icon: "reports", group: "sec", title: "Security Reports", about: "Vulnerabilities, impact, evidence and fixes, verified by running them again." },
  { id: "scan", icon: "import", group: "sec", title: "Scan a Repository", about: "Paste a GitHub link and Sentinel reads its Aiken validators for suspicious spots." },
  { id: "library", icon: "library", group: "sec", title: "Attack Library", about: "Every attack UTXORA knows, replayed against each new version so a fixed flaw cannot come back." },
  { id: "certificates", icon: "certificates", group: "sec", title: "Audit Certificates", about: "A signed record of what was audited and the results." },
  { id: "provenance", icon: "provenance", group: "sec", title: "Script Verification", about: "Proof that the audited code is the script deployed on Preprod." },
  { id: "monitoring", icon: "monitoring", group: "sec", title: "Sentinel Monitoring", about: "Sentinel watching the deployed contract for changes and suspicious transactions." },
] as const;
type Tab = (typeof TABS)[number]["id"];
const GROUPS = [
  { id: "ops", title: "Operations" },
  { id: "sec", title: "Security Center" },
] as const;

export function App() {
  const { lang, setLang, tr } = useLang();
  const fromHash = (): Tab => {
    const h = location.hash.slice(1);
    return (TABS.find((t) => t.id === h)?.id ?? "home") as Tab;
  };
  const [tab, setTab] = useState<Tab>(fromHash);
  // How many steps we are from the first view, kept in history.state so Back
  // is shown only when there is somewhere in this app to go back to.
  const current = TABS.find((t) => t.id === tab)!;
  const [roles, setRoles] = useState<string[]>([]);
  const [depth, setDepth] = useState<number>(() => history.state?.depth ?? 0);

  const go = (next: Tab) => {
    if (next === tab) return;
    const d = depth + 1;
    history.pushState({ depth: d }, "", `#${next}`);
    setTab(next);
    setDepth(d);
  };
  useEffect(() => {
    history.replaceState({ depth }, "");
    const onPop = (e: PopStateEvent) => {
      setTab(fromHash());
      setDepth(e.state?.depth ?? 0);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const [token, setToken] = useState(() => sessionStorage.getItem("koiosToken") ?? "");
  const [wallet, setWallet] = useState<Wallet>();
  const [error, setError] = useState("");
  const provider = useMemo(() => createProvider(token), [token]);
  const [wallets, setWallets] = useState(installedWallets);

  // Extensions can add themselves after the page has rendered: keep looking.
  useEffect(() => {
    const timer = setInterval(() => setWallets(installedWallets()), 1000);
    return () => clearInterval(timer);
  }, []);

  const connect = async (id: string) => {
    setError("");
    try {
      setWallet(await connectWallet(id, provider));
      localStorage.setItem(WALLET_KEY, id);
    } catch (e) {
      localStorage.removeItem(WALLET_KEY);
      setError(e instanceof Error ? e.message : JSON.stringify(e));
    }
  };

  // After a reload, reconnect the last wallet if it still has us authorised
  // (isEnabled() answers without a popup).
  const [triedReconnect, setTriedReconnect] = useState(false);
  useEffect(() => {
    const saved = localStorage.getItem(WALLET_KEY);
    if (wallet || triedReconnect || !saved || !wallets.some((w) => w.id === saved)) return;
    setTriedReconnect(true);
    void (async () => {
      try {
        if (await (window as any).cardano[saved].isEnabled?.()) await connect(saved);
      } catch {
        /* stay disconnected; the user can click Connect */
      }
    })();
  }, [wallets, wallet, triedReconnect]);

  const short = (a: string) => `${a.slice(0, 12)}…${a.slice(-6)}`;

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark" />
          <h1>
            UTXORA<small>{tr("Security intelligence")}</small>
          </h1>
        </div>
        <nav>
          {GROUPS.map((g) => (
            <div key={g.id} className="nav-group">
              <div className="nav-title">{tr(g.title)}</div>
              {TABS.filter((t) => t.group === g.id).map((t) => (
                <button key={t.id} aria-pressed={tab === t.id} onClick={() => go(t.id)}>
                  <Icon name={t.icon as IconName} />
                  {tr(t.title)}
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="foot">
          <div className="lang" role="group" aria-label={tr("Language")}>
            <button aria-pressed={lang === "es"} onClick={() => setLang("es")}>ES</button>
            <button aria-pressed={lang === "en"} onClick={() => setLang("en")}>EN</button>
          </div>
          {tr("Cardano Preprod")}
        </div>
      </aside>

      <main className="content">
        <div className="topbar">
          <div>
            {depth > 0 && tab !== "home" && (
              <button className="back" onClick={() => history.back()}>
                {tr("← Back")}
              </button>
            )}
            <h2 className="page-title"><span className="title-icon"><Icon name={current.icon as IconName} size={20} /></span>{tr(current.title)}</h2>
            <p>{tr(current.about)}</p>
          </div>
          <div className="wallet">
            <span className="chip">
              <span className="dot ok" />
              {CHAIN_SOURCE === "demeter" ? "Preprod via Demeter" : "Preprod via Koios"}
            </span>
            {wallet ? (
              <span className="chip" title={wallet.address}>
                <span className="dot ok" />
                {short(wallet.address)}
              </span>
            ) : null}
            {wallet ? (
              roles.map((r) => (
                <span key={r} className="badge role">
                  {tr(r)}
                </span>
              ))
            ) : null}
            {wallet ? null : (
              <span className="chip">
                <span className="dot" />
                {tr("Not connected")}
              </span>
            )}
          </div>
        </div>
        {error && <p className="error">{error}</p>}
        {CHAIN_SOURCE !== "demeter" && (
          <section>
            <label>
              {tr("Koios Preprod token (optional)")}
              <input
                type="password"
                value={token}
                placeholder={tr("public tier if empty")}
                onChange={(e) => {
                  setToken(e.target.value);
                  sessionStorage.setItem("koiosToken", e.target.value);
                }}
              />
            </label>
          </section>
        )}

        {tab === "home" ? (
          <Overview onGo={(t) => go(t as Tab)} />
        ) : tab === "engine" ? (
          <Engine />
        ) : tab === "simulator" ? (
          <Security />
        ) : tab === "gate" ? (
          <GateInfo />
        ) : tab === "reports" ? (
          <Reports />
        ) : tab === "scan" ? (
          <ScanRepo />
        ) : tab === "library" ? (
          <AttackLibrary />
        ) : tab === "certificates" ? (
          <AuditCertificates provider={provider} wallet={wallet} />
        ) : tab === "provenance" ? (
          <ScriptVerification provider={provider} />
        ) : tab === "monitoring" ? (
          <Monitoring provider={provider} />
        ) : wallet ? (
          <Vesting provider={provider} wallet={wallet} onRoles={setRoles} />
        ) : (
          <section className="welcome">
            <h3>{tr("Welcome to UTXORA")}</h3>
            <p>
              {tr("Lock tADA for someone and let it be released over time. Every transaction is checked by the Security Gate before you sign, and the contract has been attacked by Sentinel to prove it holds.")}
            </p>
            <p className="muted">{tr("Connect a Cardano wallet set to Preprod to start. You sign with your own wallet; UTXORA never holds your keys.")}</p>
            <div className="actions">
              {wallets.map((w) => (
                <button key={w.id} className="primary" onClick={() => connect(w.id)}>
                  {tr("Connect {name}", { name: w.name })}
                </button>
              ))}
            </div>
            {wallets.length === 0 && (
              <p className="muted">{tr("No Cardano wallet found. Install Lace or Eternl, set it to Preprod and reload.")}</p>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
