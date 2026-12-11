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

const STORAGE = "utxora.settings";
const ADA = 1_000_000n;

const ada = (lovelace: bigint) => `${(Number(lovelace) / 1e6).toLocaleString()} tADA`;
const when = (ms: number) => new Date(ms).toLocaleString();

function savedDeployment(): SettingsDeployment | null {
  const local = localStorage.getItem(STORAGE);
  if (local) return JSON.parse(local) as SettingsDeployment;
  return committed.settings as SettingsDeployment | null;
}

export function Vesting({ provider, wallet }: { provider: Provider; wallet?: Wallet }) {
  const [deployment, setDeployment] = useState(savedDeployment);
  const [paused, setPaused] = useState<boolean>();
  const [pending, setPending] = useState(false);
  const [positions, setPositions] = useState<Position[]>([]);
  const [status, setStatus] = useState("");
  const [readError, setReadError] = useState("");
  const [busy, setBusy] = useState(false);
  const [gateResult, setGateResult] = useState<{ label: string; result: GateResult }>();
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
      setReadError("Could not read the chain just now (the provider may be rate-limiting); showing the last state read. Retrying in 30 s.");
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
        setStatus(`${label} confirmed: ${txHash}.`);
        return;
      }
    }
    setStatus(`${label} submitted: ${txHash}, not seen on chain after 5 minutes. Press Refresh later.`);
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
    setStatus(`${label}: building…`);
    setGateResult(undefined);
    try {
      const built = await build();
      const intent = typeof intentOf === "function" ? intentOf() : intentOf;
      if (intent) {
        setStatus(`${label}: Security Gate checking the transaction…`);
        const result = await check(built.tx, intent);
        setGateResult({ label, result });
        if (!result.allowed) {
          setStatus(`${label} blocked by the Security Gate: not signed.`);
          return;
        }
      }
      await built.sign();
      await built.submit();
      setStatus(`${label} submitted: ${built.txHash}. Waiting for it to be on chain…`);
      await waitAndRefresh(label, built.txHash);
    } catch (e) {
      setStatus(`${label} failed: ${e instanceof Error ? e.message : JSON.stringify(e)}`);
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
        if (!settingsUtxo) throw new Error("Settings UTxO not found");
        const p = { script: script!, utxo, datum, validFrom: await chainNow(provider), settingsUtxo };
        return build(action === "claim" ? claimParts(p) : cancelParts(p));
      },
      { kind: action, position: utxo.input, datum },
    );

  const isAdmin = wallet && deployment?.authKeyHash === wallet.keyHash;

  return (
    <>
      <section>
        <h2>Protocol instance</h2>
        {!deployment || !settings || !script ? (
          <>
            <p>No instance yet. Deploying one makes your wallet its administrator.</p>
            <button disabled={!wallet || busy} onClick={launch}>
              Deploy instance
            </button>
          </>
        ) : (
          <>
            <dl>
              <dt>Vesting script address</dt>
              <dd><code>{script.address}</code></dd>
              <dt>Vesting script hash</dt>
              <dd><code>{script.hash}</code></dd>
              <dt>Settings policy ID</dt>
              <dd><code>{settings.ref.policyId}</code></dd>
              <dt>State</dt>
              <dd>{paused === undefined ? "reading…" : paused ? "Paused" : "Live"}</dd>
            </dl>
            <button onClick={() => void refresh()}>Refresh</button>
            {isAdmin && !pending && paused !== undefined && (
              <button
                disabled={busy}
                onClick={() =>
                  submit(paused ? "Propose unpause" : "Propose pause", async () =>
                    (await settings.proposePaused(!paused, await chainNow(provider))).built,
                  )
                }
              >
                {paused ? "Propose unpause" : "Propose pause"}
              </button>
            )}
            {isAdmin && pending && (
              <button
                disabled={busy}
                onClick={() => submit("Apply", async () => settings.apply(await chainNow(provider)))}
              >
                Apply pending change (about 3 minutes after proposing)
              </button>
            )}
            <details>
              <summary>Deployment data (public)</summary>
              <pre>{JSON.stringify(deployment, null, 2)}</pre>
            </details>
          </>
        )}
      </section>

      {script && (
        <section>
          <h2>Lock funds</h2>
          <label>
            Beneficiary address (empty: yourself)
            <input value={beneficiary} onChange={(e) => setBeneficiary(e.target.value)} />
          </label>
          <label>
            Amount (tADA)
            <input type="number" min="2" value={amount} onChange={(e) => setAmount(e.target.value)} />
          </label>
          <label>
            Vests linearly over (minutes)
            <input type="number" min="1" value={minutes} onChange={(e) => setMinutes(e.target.value)} />
          </label>
          <label>
            Locker can recover the rest after (minutes past the end; 1440 = 24 h)
            <input type="number" min="1" value={recovery} onChange={(e) => setRecovery(e.target.value)} />
          </label>
          <button disabled={!wallet || busy} onClick={lock}>
            Lock
          </button>
        </section>
      )}

      {status && <p className="status" role="status">{status}</p>}
      {gateResult && <GatePanel label={gateResult.label} result={gateResult.result} />}
      {readError && <p className="status">{readError}</p>}

      {script && (
        <section>
          <h2>Positions</h2>
          {positions.length === 0 && <p>None yet.</p>}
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
                  <strong>{ada(held)}</strong> locked of {ada(total)} originally; vested so far {ada(total - left)},
                  claimable now {ada(claimable)}. From {when(datum.startTime)} to {when(datum.endTime)}.
                </p>
                <code>{utxo.input.txHash}#{utxo.input.outputIndex}</code>
                <p>
                  {wallet?.keyHash === datum.beneficiary.hash && (
                    <button disabled={busy || paused} onClick={() => act("claim", position)}>
                      Claim vested
                    </button>
                  )}
                  {wallet?.keyHash === datum.locker.hash && Date.now() > datum.recoveryTime && (
                    <button disabled={busy || paused} onClick={() => act("cancel", position)}>
                      Cancel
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
