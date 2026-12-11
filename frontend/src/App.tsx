import { useMemo, useState } from "react";

import { connectWallet, createProvider, installedWallets, type Wallet } from "./chain.js";
import { Security } from "./Security.js";
import { Vesting } from "./Vesting.js";

export function App() {
  const [tab, setTab] = useState<"vesting" | "security">("vesting");
  const [token, setToken] = useState(() => sessionStorage.getItem("koiosToken") ?? "");
  const [wallet, setWallet] = useState<Wallet>();
  const [error, setError] = useState("");
  const provider = useMemo(() => createProvider(token), [token]);

  const connect = async (id: string) => {
    setError("");
    try {
      setWallet(await connectWallet(id, provider));
    } catch (e) {
      setError(e instanceof Error ? e.message : JSON.stringify(e));
    }
  };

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
            {wallet ? (
              <p>
                Connected: <code>{wallet.address}</code>
              </p>
            ) : (
              <p>
                {installedWallets().map((w) => (
                  <button key={w.id} onClick={() => connect(w.id)}>
                    Connect {w.name}
                  </button>
                ))}
                {installedWallets().length === 0 &&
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
