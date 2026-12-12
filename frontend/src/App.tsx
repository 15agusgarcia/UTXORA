import { useEffect, useMemo, useState } from "react";

import { CHAIN_SOURCE, connectWallet, createProvider, installedWallets, type Wallet } from "./chain.js";
import { useLang } from "./i18n.js";
import { Overview } from "./Overview.js";
import { Security } from "./Security.js";
import { Vesting } from "./Vesting.js";

const WALLET_KEY = "utxora.wallet";

export function App() {
  const { lang, setLang, tr } = useLang();
  type Tab = "home" | "vesting" | "security";
  const fromHash = (): Tab =>
    location.hash === "#security" ? "security" : location.hash === "#vesting" ? "vesting" : "home";
  const [tab, setTab] = useState<Tab>(fromHash);
  // How many steps we are from the first view, kept in history.state so Back
  // is shown only when there is somewhere in this app to go back to.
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
          <button aria-pressed={tab === "home"} onClick={() => go("home")}>
            {tr("Overview")}
          </button>
          <button aria-pressed={tab === "vesting"} onClick={() => go("vesting")}>
            Vesting
          </button>
          <button aria-pressed={tab === "security"} onClick={() => go("security")}>
            {tr("Security report")}
          </button>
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
            <h2>{tab === "security" ? tr("Security report") : tab === "home" ? tr("Overview") : "Vesting"}</h2>
            <p>
              {tab === "security"
                ? tr("Attacks run by Sentinel against the validators.")
                : tab === "home"
                  ? tr("Lock funds for someone and release them over time, with a contract that defends itself.")
                  : tr("Pausable vesting on Cardano Preprod, checked by the Security Gate.")}
            </p>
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
          <Overview onStart={() => go("vesting")} />
        ) : tab === "security" ? (
          <Security />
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
