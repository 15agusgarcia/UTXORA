// `just monitor [--watch]`: Sentinel Monitoring on the deployed instance in
// Preprod (through Demeter, ../.env.demeter). It lists what has happened on the
// vesting script and its Settings and what looks wrong. With --watch it keeps
// polling and prints only what is new. Read-only: it never signs or submits.

import { existsSync, readFileSync } from "node:fs";

import { TxBuilder } from "@meshsdk/core";

import { monitor, type MonitorEvent } from "./monitor.js";
import { createProvider, demeterBlockfrostUrl, loadDemeterPorts } from "./node.js";
import { ProtocolSettings } from "./settings.js";
import { pausableVestingScript } from "./vesting.js";

const watch = process.argv.includes("--watch");
loadDemeterPorts();
const url = demeterBlockfrostUrl("preprod");
if (!url) {
  console.error("Needs a Demeter Blockfrost port for Preprod in ../.env.demeter.");
  process.exit(1);
}
if (!existsSync("settings.json")) {
  console.error("settings.json not found: paste the frontend's Technical data into off-chain/settings.json.");
  process.exit(1);
}
const deployment = JSON.parse(readFileSync("settings.json", "utf-8"));
const provider = createProvider({ kind: "blockfrost", url });
const settings = new ProtocolSettings({ provider, network: "preprod", deployment, wallet: undefined as never });
const script = pausableVestingScript(new TxBuilder({ network: "preprod", provider }), settings.ref);
const unit = settings.ref.policyId + settings.ref.tokenName;

const when = (t?: number) => (t ? new Date(t).toISOString().replace("T", " ").slice(0, 19) : "unknown time");
const line = (e: MonitorEvent) =>
  `${when(e.time)}  ${e.kind.padEnd(8)} ${e.txHash.slice(0, 16)}…${e.lovelace > 0n ? `  ${Number(e.lovelace) / 1e6} tADA` : ""}`;

// Blockfrost answers 404 for an address that never held anything: an empty history.
const txsOf = (address: string) =>
  provider.fetchAddressTxs(address).catch((e) => {
    if (/"status(_code)?":\s*404|not been found|not found/i.test(e instanceof Error ? e.message : JSON.stringify(e))) return [];
    throw e;
  });

const seen = new Set<string>();
async function once(first: boolean) {
  const scriptTxs = await txsOf(script.address);
  const settingsTxs = await txsOf(settings.ref.address);
  const report = monitor({ script, settings: { address: settings.ref.address, unit }, scriptTxs, settingsTxs });
  if (first) console.log(`Vesting script ${script.address}\nSettings        ${settings.ref.address}\n${report.events.length} event(s), protocol ${report.paused === undefined ? "state unknown" : report.paused ? "PAUSED" : "live"}\n`);
  for (const e of report.events) {
    if (seen.has(e.txHash)) continue;
    seen.add(e.txHash);
    console.log(line(e));
    for (const a of e.alerts) console.log(`    [${a.severity.toUpperCase()}] ${a.title}: ${a.detail}`);
  }
  if (first) console.log(report.alerts.length === 0 ? "\nNo alerts." : `\n${report.alerts.length} alert(s).`);
}

await once(true);
while (watch) {
  await new Promise((r) => setTimeout(r, 30_000));
  await once(false).catch((e) => console.error(`poll failed: ${e instanceof Error ? e.message : e}`));
}
