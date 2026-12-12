import { requiredRemainder } from "@contracts-library/meshjs";
import { deserializeAddress, TxBuilder } from "@meshsdk/core";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  cancelParts,
  claimParts,
  findSettingsUtxo,
  gate,
  type GateResult,
  type Intent,
  launchSettings,
  lockParts,
  pausableVestingScript,
  ProtocolSettings,
  type SettingsDeployment,
  type VestingDatum,
} from "utxora-off-chain";

import { chainNow, fetchPositions, NETWORK, nodeEvaluator, type Position, type Provider, type Wallet } from "./chain.js";
import committed from "./deployment.json";
import { GatePanel } from "./Gate.js";
import { useT } from "./i18n.js";

const STORAGE = "utxora.settings";
const ADA = 1_000_000n;

const ada = (lovelace: bigint) => `${(Number(lovelace) / 1e6).toLocaleString()} tADA`;
const when = (ms: number) => new Date(ms).toLocaleString();

function savedDeployment(): SettingsDeployment | null {
  const local = localStorage.getItem(STORAGE);
  if (local) return JSON.parse(local) as SettingsDeployment;
  return committed.settings as SettingsDeployment | null;
}

export function Vesting({
  provider,
  wallet,
  onRoles,
}: {
  provider: Provider;
  wallet?: Wallet;
  onRoles?: (roles: string[]) => void;
}) {
  const tr = useT();
  const [deployment, setDeployment] = useState(savedDeployment);
  const [paused, setPaused] = useState<boolean>();
  const [pending, setPending] = useState(false);
  const [positions, setPositions] = useState<Position[]>([]);
  const [status, setStatus] = useState("");
  const [readError, setReadError] = useState("");
  const [busy, setBusy] = useState(false);
  const [gateResult, setGateResult] = useState<{ label: string; result: GateResult }>();
  const [showLock, setShowLock] = useState(false);
  const [beneficiary, setBeneficiary] = useState("");
  const [amount, setAmount] = useState("10");
  const [minutes, setMinutes] = useState("60");
  // Minutes after the end of vesting before the locker may cancel. 24 h by
  // default; shorten it only to test Cancel.
  const [recovery, setRecovery] = useState("1440");

  const settings = useMemo(
    () =>
      deployment &&
      new ProtocolSettings({
        provider,
        network: NETWORK,
        // Reading needs no wallet; transactions below require one.
        wallet: wallet?.api,
        deployment,
      }),
    [deployment, provider, wallet],
  );
  const script = useMemo(
    () => settings && pausableVestingScript(new TxBuilder({ network: NETWORK, provider }), settings.ref),
    [settings, provider],
  );

  const refresh = useCallback(async () => {
    if (!settings || !script) return;
    try {
      const state = await settings.read();
      setPaused(state.paused);
      setPending(state.pending !== null);
      setPositions(await fetchPositions(provider, script.address));
      setReadError("");
    } catch {
      // Mesh's providers turn some failed requests (e.g. a rate limit) into
      // "no UTxOs", so this is usually transient: keep the last
      // good state and retry on the next refresh.
      setReadError(tr("Could not read the chain just now (the provider may be rate-limiting); showing the last state read. Retrying in 30 s."));
    }
  }, [settings, script, provider]);

  // Read the chain on load and every 30 s, so the page never shows a stale state for long.
  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), 30_000);
    return () => clearInterval(timer);
  }, [refresh]);

  /** Poll until `txHash` is on chain (up to 5 min), then refresh. */
  const waitAndRefresh = async (label: string, txHash: string) => {
    const deadline = Date.now() + 300_000;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 5_000));
      const onChain = await provider.fetchUTxOs(txHash).then((u) => u.length > 0, () => false);
      if (onChain) {
        // The address index can trail the tx by a moment: read now and again shortly.
        await refresh();
        setTimeout(() => void refresh(), 10_000);
        setStatus(tr("{label} confirmed: {hash}.", { label: tr(label), hash: txHash }));
        return;
      }
    }
    setStatus(tr("{label} submitted: {hash}, not seen on chain after 5 minutes. Press Refresh later.", { label: tr(label), hash: txHash }));
  };

  /**
   * The Security Gate: decode the built transaction from its bytes, read the
   * protocol state again, and check both against the protocol's rules.
   */
  const check = async (txCbor: string, intent: Intent): Promise<GateResult> => {
    const decoded = await new TxBuilder({ network: NETWORK, provider }).fromCbor(txCbor);
    const state = await settings!.read();
    setPaused(state.paused);
    return gate({
      tx: decoded,
      intent,
      script: { address: script!.address, hash: script!.hash },
      settingsUnit: settings!.ref.policyId + settings!.ref.tokenName,
      paused: state.paused,
      walletKeyHash: wallet!.keyHash,
      evaluate: nodeEvaluator,
    });
  };

  /**
   * Build, check with the Security Gate (for vesting transactions), sign and
   * submit; then wait for the tx and refresh on its own. A transaction the
   * Gate blocks is never sent to the wallet.
   */
  const submit = async (label: string, build: () => Promise<any>, intentOf?: Intent | (() => Intent | undefined)) => {
    setBusy(true);
    setStatus(tr("{label}: building…", { label: tr(label) }));
    setGateResult(undefined);
    try {
      const built = await build();
      const intent = typeof intentOf === "function" ? intentOf() : intentOf;
      if (intent) {
        setStatus(tr("{label}: Security Gate checking the transaction…", { label: tr(label) }));
        const result = await check(built.tx, intent);
        setGateResult({ label, result });
        if (!result.allowed) {
          setStatus(tr("{label} blocked by the Security Gate: not signed.", { label: tr(label) }));
          return;
        }
      }
      await built.sign();
      await built.submit();
      setStatus(tr("{label} submitted: {hash}. Waiting for it to be on chain…", { label: tr(label), hash: built.txHash }));
      await waitAndRefresh(label, built.txHash);
    } catch (e) {
      setStatus(tr("{label} failed: {error}", { label: tr(label), error: e instanceof Error ? e.message : JSON.stringify(e) }));
    } finally {
      setBusy(false);
    }
  };

  const build = (parts: Parameters<TxBuilder["build"]>[0]) =>
    new TxBuilder({ network: NETWORK, provider }).build(parts, { payer: wallet!.api });

  const launch = () =>
    submit("Deploy", async () => {
      const { built, deployment: created } = await launchSettings({
        provider,
        network: NETWORK,
        wallet: wallet!.api,
      });
      return {
        txHash: built.txHash,
        sign: () => built.sign(),
        submit: async () => {
          await built.submit();
          localStorage.setItem(STORAGE, JSON.stringify(created));
          setDeployment(created);
        },
      };
    });

  const lock = () => {
    // The datum needs the chain's time, so the intent is known only after the build.
    let intent: Intent | undefined;
    return submit("Lock", async () => {
      const now = await chainNow(provider);
      const end = now + Number(minutes) * 60_000;
      const datum: VestingDatum = {
        beneficiary: {
          kind: "key",
          hash: beneficiary.trim() ? deserializeAddress(beneficiary.trim()).pubKeyHash : wallet!.keyHash,
        },
        locker: { kind: "key", hash: wallet!.keyHash },
        vesting: [{ policyId: "", assetName: "", total: BigInt(Math.round(Number(amount))) * ADA }],
        startTime: now,
        endTime: end,
        recoveryTime: end + Math.max(1, Number(recovery)) * 60_000,
      };
      intent = { kind: "lock", datum };
      return build(lockParts(script!, datum));
    }, () => intent);
  };

  const act = (action: "claim" | "cancel", { utxo, datum }: Position) =>
    submit(
      action === "claim" ? "Claim" : "Cancel",
      async () => {
        const settingsUtxo = await findSettingsUtxo(provider, settings!.ref);
        if (!settingsUtxo) throw new Error(tr("Settings UTxO not found"));
        const p = { script: script!, utxo, datum, validFrom: await chainNow(provider), settingsUtxo };
        return build(action === "claim" ? claimParts(p) : cancelParts(p));
      },
      { kind: action, position: utxo.input, datum },
    );

  const isAdmin = wallet && deployment?.authKeyHash === wallet.keyHash;

  // What is wrong with the lock form right now, if anything: the Lock button
  // stays disabled until it is empty, and says why.
  const problem = (() => {
    if (!(Number(amount) >= 2)) return "The amount must be at least 2 tADA.";
    if (!(Number(minutes) >= 1)) return "The vesting time must be at least 1 minute.";
    if (!(Number(recovery) >= 1)) return "The recovery time must be at least 1 minute.";
    if (beneficiary.trim()) {
      try {
        if (!deserializeAddress(beneficiary.trim()).pubKeyHash) return "The beneficiary must be a wallet address, not a script.";
      } catch {
        return "The beneficiary is not a valid address.";
      }
    }
    return "";
  })();

  // Tell the header what this wallet is here: admin, beneficiary and/or locker.
  const roleKey = [
    isAdmin ? "Administrator" : "",
    positions.some((p) => p.datum.beneficiary.hash === wallet?.keyHash) ? "Beneficiary" : "",
    positions.some((p) => p.datum.locker.hash === wallet?.keyHash) ? "Locker" : "",
  ]
    .filter(Boolean)
    .join(",");
  useEffect(() => onRoles?.(roleKey ? roleKey.split(",") : []), [roleKey]);

  return (
    <>
      <section className="guide">
        <details open={!deployment}>
        <summary>{tr("How it works")}</summary>
        <ol className="steps">
          <li className={deployment ? "done" : "current"}>
            <strong>{tr("Deploy the protocol")}</strong>
            <span>{tr("Once per instance. It creates the pause switch; whoever deploys it is the administrator.")}</span>
          </li>
          <li className={!deployment ? "" : positions.length ? "done" : "current"}>
            <strong>{tr("Lock funds")}</strong>
            <span>{tr("Put tADA in the contract for a beneficiary. It becomes available little by little over time.")}</span>
          </li>
          <li className={positions.length ? "current" : ""}>
            <strong>{tr("Claim or cancel")}</strong>
            <span>{tr("The beneficiary claims what has vested. The locker can recover the rest after the recovery time.")}</span>
          </li>
        </ol>
        <p className="muted">
          {tr("Before your wallet is asked to sign, the")} <strong>Security Gate</strong>{" "}
          {tr("checks the transaction against the protocol's rules. If something is off, it is blocked and never reaches your wallet.")}
        </p>
        </details>
      </section>

      <div className="stats">
        <div className="stat">
          <div className="label">{tr("Protocol")}</div>
          <div className={`value ${!deployment || paused === undefined ? "muted" : paused ? "bad" : "ok"}`}>
            {!deployment ? tr("Not deployed") : paused === undefined ? tr("Reading…") : paused ? tr("Paused") : tr("Live")}
          </div>
        </div>
        <div className="stat">
          <div className="label">{tr("Open locks")}</div>
          <div className="value">{positions.length}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("Total locked")}</div>
          <div className="value">
            {ada(
              positions.reduce(
                (sum, { utxo }) => sum + BigInt(utxo.output.amount.find((a) => a.unit === "lovelace")?.quantity ?? "0"),
                0n,
              ),
            )}
          </div>
        </div>
      </div>

      <section>
        <h2>{tr("1. Protocol")}</h2>
        {!deployment || !settings || !script ? (
          <>
            <p className="muted">
              {tr("The contract that holds the locked funds and the pause switch. While it is paused, nobody can claim or cancel.")}
            </p>
            <p>{tr("Nothing deployed yet. Deploying makes your wallet the administrator, the only one who can pause.")}</p>
            <button className="primary" disabled={!wallet || busy} onClick={launch}>
              {tr("Deploy protocol")}
            </button>
          </>
        ) : (
          <>
            <button onClick={() => void refresh()}>{tr("Refresh")}</button>
            {isAdmin && !pending && paused !== undefined && (
              <button
                disabled={busy}
                onClick={() =>
                  submit(paused ? "Propose unpause" : "Propose pause", async () =>
                    (await settings.proposePaused(!paused, await chainNow(provider))).built,
                  )
                }
              >
                {tr(paused ? "Propose unpause" : "Propose pause")}
              </button>
            )}
            {isAdmin && pending && (
              <button
                disabled={busy}
                onClick={() => submit("Apply", async () => settings.apply(await chainNow(provider)))}
              >
                {tr("Apply the pending change (available about 3 minutes after proposing)")}
              </button>
            )}
            <details>
              <summary>{tr("Technical data")}</summary>
              <dl>
                <dt>{tr("Contract address")}</dt>
                <dd><code>{script.address}</code></dd>
                <dt>{tr("Contract hash")}</dt>
                <dd><code>{script.hash}</code></dd>
                <dt>{tr("Pause switch ID")}</dt>
                <dd><code>{settings.ref.policyId}</code></dd>
              </dl>
              <p className="muted">{tr("Public data of this instance; share it to use the same one elsewhere.")}</p>
              <pre>{JSON.stringify(deployment, null, 2)}</pre>
            </details>
          </>
        )}
      </section>

      {script && !showLock && positions.length > 0 && (
        <button className="primary" onClick={() => setShowLock(true)}>
          {tr("+ New lock")}
        </button>
      )}
      {(!script || showLock || positions.length === 0) && (
        <section className={script ? "" : "step locked"}>
          <h2>{script ? "" : "🔒 "}{tr("2. Lock funds")}</h2>
          {!script && <p className="step-note">{tr("Locked: deploy the protocol in step 1 first.")}</p>}
          <p className="muted">
            {tr("The tADA go into the contract. The beneficiary can claim them gradually until the end of the vesting time.")}
          </p>
          <fieldset className="fields" disabled={!script || busy}>
          <label>
            <span className="lbl">{tr("Beneficiary")}<small>{tr("Address of who can claim the funds (addr_test1…). Empty: yourself.")}</small></span>
            <input value={beneficiary} onChange={(e) => setBeneficiary(e.target.value)} />
          </label>
          <label>
            <span className="lbl">{tr("Amount (tADA)")}<small>{tr("Total to lock, at least 2. Example: 10.")}</small></span>
            <input type="number" min="2" value={amount} onChange={(e) => setAmount(e.target.value)} />
          </label>
          <label>
            <span className="lbl">{tr("Vesting time (minutes)")}<small>{tr("Until everything is available. 60 = 1 hour.")}</small></span>
            <input type="number" min="1" value={minutes} onChange={(e) => setMinutes(e.target.value)} />
          </label>
          <label>
            <span className="lbl">{tr("Recovery time (minutes)")}<small>{tr("After the end, you can take back what is unclaimed. 1440 = 24 h.")}</small></span>
            <input type="number" min="1" value={recovery} onChange={(e) => setRecovery(e.target.value)} />
          </label>
          </fieldset>
          {script && problem && <p className="error">{tr(problem)}</p>}
          <div className="actions">
            <button className="primary" disabled={!wallet || busy || !script || !!problem} onClick={lock}>
              {tr("Lock")}
            </button>
          </div>
        </section>
      )}

      {status && <p className="status" role="status">{status}</p>}
      {gateResult && <GatePanel label={gateResult.label} result={gateResult.result} />}
      {readError && <p className="status">{readError}</p>}

      {!script && (
        <section className="step locked">
          <h2>🔒 {tr("3. Your locks")}</h2>
          <p className="step-note">{tr("Locked: you need a protocol and at least one lock first.")}</p>
        </section>
      )}
      {script && (
        <section>
          <h2>{tr("3. Your locks")}</h2>
          <p className="muted">
            {tr("Claim takes what has already vested (beneficiary). Cancel returns the rest to whoever locked it, once the recovery time has passed.")}
          </p>
          {positions.length === 0 && <p className="muted">{tr("No locks yet. Create one in step 2.")}</p>}
          {positions.map((position) => {
            const { utxo, datum } = position;
            const total = datum.vesting[0]?.total ?? 0n;
            const left = requiredRemainder(datum, Date.now())[0]?.total ?? 0n;
            // The datum keeps the original total after a claim; the UTxO holds what is left.
            const held = BigInt(utxo.output.amount.find((a) => a.unit === "lovelace")?.quantity ?? "0");
            const claimable = held > left ? held - left : 0n;
            return (
              <article key={`${utxo.input.txHash}#${utxo.input.outputIndex}`}>
                <p>
                  <strong>{ada(held)}</strong>{" "}
                  {tr("locked of {total} originally; vested so far {vested}, claimable now {claimable}. From {from} to {to}.", {
                    total: ada(total),
                    vested: ada(total - left),
                    claimable: ada(claimable),
                    from: when(datum.startTime),
                    to: when(datum.endTime),
                  })}
                </p>
                <code>{utxo.input.txHash}#{utxo.input.outputIndex}</code>
                <p>
                  {wallet?.keyHash === datum.beneficiary.hash && (
                    <button className="primary" disabled={busy || paused} onClick={() => act("claim", position)}>
                      {tr("Claim what has vested")}
                    </button>
                  )}
                  {wallet?.keyHash === datum.locker.hash && Date.now() > datum.recoveryTime && (
                    <button disabled={busy || paused} onClick={() => act("cancel", position)}>
                      {tr("Cancel")}
                    </button>
                  )}
                </p>
              </article>
            );
          })}
        </section>
      )}
    </>
  );
}
