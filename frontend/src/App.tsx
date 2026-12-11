import { useEffect, useMemo, useState } from "react";

import { CHAIN_SOURCE, connectWallet, createProvider, installedWallets, type Wallet } from "./chain.js";
import { Security } from "./Security.js";
import { Vesting } from "./Vesting.js";

const WALLET_KEY = "utxora.wallet";

export function App() {
  const [tab, setTab] = useState<"vesting" | "security">("vesting");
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

  return (
    <main>
      <header>
        <h1>UTXORA</h1>
        <p>Pausable vesting on Cardano Preprod, attacked by Sentinel.</p>
        <nav>
          <button aria-pressed={tab === "vesting"} onClick={() => setTab("vesting")}>
            Vesting
          </button>
          <button aria-pressed={tab === "security"} onClick={() => setTab("security")}>
            Security report
          </button>
        </nav>
      </header>

      {tab === "security" ? (
        <Security />
      ) : (
        <>
          <section>
            <h2>Connection</h2>
            {CHAIN_SOURCE === "demeter" ? (
              <p>Chain: Preprod via Demeter.</p>
            ) : (
              <label>
                Koios Preprod token (optional)
                <input
                  type="password"
                  value={token}
                  placeholder="public tier if empty"
                  onChange={(e) => {
                    setToken(e.target.value);
                    sessionStorage.setItem("koiosToken", e.target.value);
                  }}
                />
              </label>
            )}
            {wallet ? (
              <p>
                Connected: <code>{wallet.address}</code>
              </p>
            ) : (
              <p>
                {wallets.map((w) => (
                  <button key={w.id} onClick={() => connect(w.id)}>
                    Connect {w.name}
                  </button>
                ))}
                {wallets.length === 0 &&
                  "No Cardano wallet found. Install Lace or Eternl and set it to Preprod."}
              </p>
            )}
            {error && <p className="error">{error}</p>}
          </section>
          <Vesting provider={provider} wallet={wallet} />
        </>
      )}
    </main>
  );
}
