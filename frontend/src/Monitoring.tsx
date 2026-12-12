// Sentinel Monitoring: watches the deployed instance on Preprod. It reads the
// history of the vesting script and of its pause switch, classifies every
// transaction and raises an alert when one breaks a rule of the protocol.
// Between scans it only checks whether the UTxOs of those two addresses changed.

import { useCallback, useEffect, useRef, useState } from "react";
import { TxBuilder } from "@meshsdk/core";
import { monitor, pausableVestingScript, ProtocolSettings, type MonitorReport, type SettingsDeployment } from "utxora-off-chain";

import { NETWORK, orEmpty, type Provider } from "./chain.js";
import { BarList, ChartGrid, type Point, StepLine } from "./Charts.js";
import { useT } from "./i18n.js";

const EVERY_MS = 30_000;
const KIND: Record<string, string> = {
  lock: "Lock",
  claim: "Claim",
  cancel: "Cancel",
  spend: "Spend",
  pause: "Paused",
  unpause: "Resumed",
  proposal: "Change proposed",
  stray: "Funds without a datum",
};
const SEVERITY = { critical: "bad", warn: "warn", info: "good" } as const;
const ada = (l: bigint) => `${(Number(l) / 1e6).toLocaleString()} tADA`;

export function Monitoring({ provider }: { provider: Provider }) {
  const tr = useT();
  const [report, setReport] = useState<MonitorReport>();
  const [error, setError] = useState("");
  const [checkedAt, setCheckedAt] = useState<number>();
  const [scanning, setScanning] = useState(false);
  const [noInstance, setNoInstance] = useState(false);
  const signature = useRef("");

  const scan = useCallback(
    async (force: boolean) => {
      const raw = localStorage.getItem("utxora.settings");
      if (!raw) return setNoInstance(true);
      setNoInstance(false);
      try {
        const deployment = JSON.parse(raw) as SettingsDeployment;
        const settings = new ProtocolSettings({ provider, network: NETWORK, deployment, wallet: undefined as never });
        const script = pausableVestingScript(new TxBuilder({ network: NETWORK, provider }), settings.ref);
        // Cheap check first: did either address change since the last scan?
        const now = JSON.stringify(
          (await Promise.all([orEmpty(provider.fetchAddressUTxOs(script.address)), orEmpty(provider.fetchAddressUTxOs(settings.ref.address))])).map((us) =>
            us.map((u) => `${u.input.txHash}#${u.input.outputIndex}`).sort(),
          ),
        );
        setCheckedAt(Date.now());
        setError("");
        if (!force && now === signature.current) return;
        setScanning(true);
        const [scriptTxs, settingsTxs] = await Promise.all([
          orEmpty(provider.fetchAddressTxs(script.address)),
          orEmpty(provider.fetchAddressTxs(settings.ref.address)),
        ]);
        setReport(monitor({ script, settings: { address: settings.ref.address, unit: settings.ref.policyId + settings.ref.tokenName }, scriptTxs, settingsTxs }));
        signature.current = now;
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setScanning(false);
      }
    },
    [provider],
  );

  useEffect(() => {
    signature.current = "";
    void scan(true);
    const timer = setInterval(() => void scan(false), EVERY_MS);
    return () => clearInterval(timer);
  }, [scan]);

  const critical = report?.alerts.filter((a) => a.severity === "critical").length ?? 0;
  const warnings = report?.alerts.filter((a) => a.severity === "warn").length ?? 0;
  // tADA held by the vesting script after each lock, claim or cancel.
  const balance: Point[] = [];
  const kinds: Record<string, number> = {};
  if (report) {
    let held = 0;
    for (const e of report.events) {
      kinds[e.kind] = (kinds[e.kind] ?? 0) + 1;
      if (!e.time) continue;
      if (e.kind === "lock" || e.kind === "stray") held += Number(e.lovelace);
      else if (e.kind === "claim" || e.kind === "cancel" || e.kind === "spend") held -= Number(e.lovelace);
      else continue;
      balance.push({ t: e.time, v: Math.max(0, held) / 1e6, note: tr(KIND[e.kind] ?? e.kind) });
    }
  }
  const tada = (v: number) => `${v.toLocaleString(undefined, { maximumFractionDigits: 2 })}`;
  const rules = [
    "Spent while the protocol was paused",
    "More than what had vested left the script",
    "A continuing output has a different datum",
    "Funds sent to an address that is not a party of the lock",
    "Funds sent to the vesting script without a valid datum",
  ];

  if (noInstance) {
    return (
      <section>
        <p className="muted">{tr("There is no instance to watch from this browser yet. Deploy one in Vesting, and Sentinel will start watching it.")}</p>
      </section>
    );
  }

  return (
    <>
      <p className="muted">
        {tr("Sentinel reads the chain every 30 seconds. It classifies each transaction on your vesting contract and its pause switch, and raises an alert when one breaks a rule of the protocol.")}
      </p>
      <div className="stats">
        <div className="stat">
          <div className="label">{tr("Sentinel")}</div>
          <div className={`value ${error ? "bad" : "ok"}`}>{error ? tr("Cannot read the chain") : tr("Watching")}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("Protocol")}</div>
          <div className={`value ${report?.paused === undefined ? "muted" : report.paused ? "bad" : "ok"}`}>
            {report === undefined ? tr("Reading…") : report.paused === undefined ? "–" : report.paused ? tr("Paused") : tr("Live")}
          </div>
        </div>
        <div className="stat">
          <div className="label">{tr("Alerts")}</div>
          <div className={`value ${critical ? "bad" : warnings ? "warn" : "ok"}`}>{report ? critical + warnings : "–"}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("Events seen")}</div>
          <div className="value">{report?.events.length ?? "–"}</div>
        </div>
      </div>

      {report && report.events.length > 0 && (
        <ChartGrid>
          {balance.length >= 2 && <StepLine title={tr("tADA held by the contract")} points={balance} unit="tADA" format={tada} />}
          <BarList
            title={tr("Activity by type")}
            bars={Object.entries(kinds)
              .sort((a, b) => b[1] - a[1])
              .map(([k, value]) => ({ label: tr(KIND[k] ?? k), value }))}
          />
        </ChartGrid>
      )}

      <section className={`gate ${critical ? "gate-blocked" : "gate-allowed"}`}>
        <h3>{tr("Alerts")}</h3>
        {report && report.alerts.length === 0 && (
          <p>✓ {tr("Nothing on the chain breaks the protocol's rules.")}</p>
        )}
        {report?.events.flatMap((e) =>
          e.alerts.map((a) => (
            <article key={`${e.txHash}-${a.id}`}>
              <p>
                <span className={`verdict ${SEVERITY[a.severity]}`}>{a.severity}</span> <strong>{tr(a.title)}</strong>
              </p>
              <p className="muted">{a.detail}</p>
              <code>{e.txHash}</code>
            </article>
          )),
        )}
        {error && <p className="error">{error}</p>}
        <p className="muted">
          {checkedAt && `${tr("Last check")}: ${new Date(checkedAt).toLocaleTimeString()}`}{" "}
          <button disabled={scanning} onClick={() => void scan(true)}>
            {scanning ? tr("Scanning…") : tr("Scan now")}
          </button>
        </p>
      </section>

      <section>
        <h3>{tr("Activity")}</h3>
        {report?.events.length === 0 && <p className="muted">{tr("Nothing has happened on this instance yet.")}</p>}
        {report && [...report.events].reverse().map((e) => (
          <article key={e.txHash}>
            <p>
              <span className={`verdict ${e.alerts.length ? "bad" : ""}`}>{tr(KIND[e.kind] ?? e.kind)}</span>{" "}
              {e.lovelace > 0n && <strong>{ada(e.lovelace)}</strong>}{" "}
              <span className="muted">{e.time ? new Date(e.time).toLocaleString() : ""}</span>
            </p>
            <a href={`https://preprod.cardanoscan.io/transaction/${e.txHash}`} target="_blank" rel="noreferrer">
              <code>{e.txHash.slice(0, 24)}…</code>
            </a>
          </article>
        ))}
      </section>

      <section>
        <h3>{tr("What Sentinel watches")}</h3>
        <ul className="plain">
          {rules.map((r) => (
            <li key={r}>• {tr(r)}</li>
          ))}
        </ul>
        <p className="muted">
          {tr("It cannot see signatures: a spend without the right signature is refused by the validator before it reaches the chain. It only reads transactions that are already on the chain.")}
        </p>
      </section>
    </>
  );
}
