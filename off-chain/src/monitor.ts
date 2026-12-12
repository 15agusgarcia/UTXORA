// Sentinel Monitoring: reads what has happened on the vesting script and on its
// Settings (the pause switch) and flags what would break the protocol's rules
// (spec/vesting.md). It works on transactions already decoded by the provider,
// so the same code runs in the browser and in the CLI. Browser-safe.
//
// What it can and cannot see: it checks what the chain data shows (funds
// leaving, datums, the pause state at the time). It cannot see signatures, so
// "spent without the beneficiary's or locker's signature" is left to the
// validator, which refuses it; if such a spend were on chain it would still
// show up here as value leaving to a stranger.

import { requiredRemainder } from "@contracts-library/meshjs";
import { deserializeAddress } from "@meshsdk/core";
import type { TransactionInfo, UTxO } from "@meshsdk/core";

import { decodeSettings } from "./settings.js";
import { decodeVestingDatum } from "./vesting.js";

export type Severity = "info" | "warn" | "critical";

export type Alert = { id: string; severity: Severity; title: string; detail: string };

export type EventKind = "lock" | "claim" | "cancel" | "spend" | "pause" | "unpause" | "proposal" | "stray";

export type MonitorEvent = {
  txHash: string;
  /** Block time in ms; undefined when the provider did not report it. */
  time: number | undefined;
  kind: EventKind;
  /** Lovelace that entered (lock) or left (spend) the vesting script. */
  lovelace: bigint;
  alerts: Alert[];
};

export type MonitorInput = {
  script: { address: string };
  settings: { address: string; unit: string };
  /** Transactions at the vesting script's address. */
  scriptTxs: TransactionInfo[];
  /** Transactions at the Settings address. */
  settingsTxs: TransactionInfo[];
};

export type MonitorReport = {
  /** Oldest first. */
  events: MonitorEvent[];
  alerts: Alert[];
  /** Pause state after the last change seen; undefined if none was seen. */
  paused: boolean | undefined;
};

/**
 * An input or output as the monitor reads it. Providers differ: Mesh types them
 * as `UTxO`, but Blockfrost's answer arrives in its own raw shape
 * (`address`, `amount`, `inline_datum`, and `reference` / `collateral` flags
 * mixed in with the real inputs). Both are accepted.
 */
type Io = { address: string; lovelace: bigint; datum: string | undefined; spent: boolean };

function io(u: UTxO | Record<string, any>): Io {
  const o: Record<string, any> = (u as UTxO).output ?? u;
  const amount: { unit: string; quantity: string }[] = o.amount ?? [];
  return {
    address: o.address,
    lovelace: BigInt(amount.find((a) => a.unit === "lovelace")?.quantity ?? "0"),
    datum: o.plutusData ?? o.inline_datum ?? undefined,
    // Reference inputs are only read and collateral is taken only if a script
    // fails: neither is spent by a successful transaction.
    spent: !(u as Record<string, any>).reference && !(u as Record<string, any>).collateral,
  };
}
const holdsUnit = (u: UTxO | Record<string, any>, unit: string) =>
  ((u as UTxO).output ?? (u as Record<string, any>)).amount?.some((a: { unit: string }) => a.unit === unit);
const sum = (us: Io[]) => us.reduce((n, u) => n + u.lovelace, 0n);
const ada = (l: bigint) => `${Number(l) / 1e6} tADA`;
const timeOf = (tx: TransactionInfo) => (tx.blockTime ? tx.blockTime * 1000 : undefined);
const same = (a?: string, b?: string) => !!a && !!b && a.toLowerCase() === b.toLowerCase();

/** The inline vesting datum of an input or output, if it holds one. */
const decodeDatum = (o: Io) =>
  o.datum ? decodeVestingDatum({ input: { txHash: "", outputIndex: 0 }, output: { address: o.address, amount: [], plutusData: o.datum } }) : undefined;

function keyHashOf(address: string): string | undefined {
  try {
    return deserializeAddress(address).pubKeyHash || undefined;
  } catch {
    return undefined;
  }
}

/** The pause state over time, from the transactions that touched the Settings UTxO. */
export function pauseTimeline(settingsTxs: TransactionInfo[], address: string, unit: string) {
  const states: { time: number; txHash: string; paused: boolean; pending: boolean }[] = [];
  for (const tx of [...settingsTxs].sort((a, b) => (a.blockTime ?? 0) - (b.blockTime ?? 0))) {
    const out = tx.outputs.find((o) => io(o).address === address && holdsUnit(o, unit) && io(o).datum);
    if (!out) continue;
    try {
      const { state } = decodeSettings(io(out).datum!);
      states.push({ time: timeOf(tx) ?? 0, txHash: tx.hash, paused: state.paused, pending: state.pending !== null });
    } catch {
      /* a datum that is not Settings': nothing to learn from it */
    }
  }
  return states;
}

export function monitor(input: MonitorInput): MonitorReport {
  const events: MonitorEvent[] = [];
  const timeline = pauseTimeline(input.settingsTxs, input.settings.address, input.settings.unit);
  const pausedAt = (t: number | undefined) => {
    if (t === undefined) return undefined;
    let paused: boolean | undefined;
    for (const s of timeline) if (s.time <= t) paused = s.paused;
    return paused;
  };

  // Settings changes.
  timeline.forEach((s, i) => {
    const before = timeline[i - 1];
    if (!before) return;
    if (s.paused !== before.paused) {
      events.push({ txHash: s.txHash, time: s.time, kind: s.paused ? "pause" : "unpause", lovelace: 0n, alerts: [] });
    } else if (s.pending && !before.pending) {
      events.push({ txHash: s.txHash, time: s.time, kind: "proposal", lovelace: 0n, alerts: [] });
    }
  });

  // The vesting script.
  for (const tx of input.scriptTxs) {
    const time = timeOf(tx);
    const inputs = tx.inputs.map(io).filter((i) => i.spent && i.address === input.script.address);
    const outputs = tx.outputs.map(io).filter((o) => o.address === input.script.address);
    const alerts: Alert[] = [];
    const add = (id: string, severity: Severity, title: string, detail: string) => alerts.push({ id, severity, title, detail });

    if (tx.validContract === false) continue; // a failed script: only collateral moved

    if (inputs.length === 0) {
      let kind: EventKind = "lock";
      for (const o of outputs) {
        if (!decodeDatum(o)) {
          kind = "stray";
          add("no-datum", "warn", "Funds sent to the vesting script without a valid datum", `${ada(o.lovelace)} cannot be claimed by anyone.`);
        }
      }
      events.push({ txHash: tx.hash, time, kind, lovelace: sum(outputs), alerts });
      continue;
    }

    const datums = inputs.map((i) => ({ utxo: i, datum: decodeDatum(i) }));
    const parties = new Set(datums.flatMap((d) => (d.datum ? [d.datum.beneficiary.hash, d.datum.locker.hash] : [])));
    const left = sum(inputs) - sum(outputs);

    if (pausedAt(time) === true) {
      add("paused", "critical", "Spent while the protocol was paused", "The pause freezes every claim and cancel (invariant 1).");
    }
    for (const o of outputs) {
      if (!inputs.some((i) => same(i.datum, o.datum))) {
        add("datum-changed", "critical", "A continuing output has a different datum", "The remainder must keep the original datum (a changed datum can hijack it).");
      }
    }
    if (time !== undefined && datums.every((d) => d.datum)) {
      const required = datums.reduce(
        (n, d) => n + (requiredRemainder(d.datum!, time).find((a) => a.policyId === "")?.total ?? 0n),
        0n,
      );
      const recovered = datums.every((d) => time > d.datum!.recoveryTime);
      if (!recovered && sum(outputs) < required) {
        add("over-withdrawn", "critical", "More than what had vested left the script", `Kept ${ada(sum(outputs))}; at least ${ada(required)} had to stay.`);
      }
    }
    for (const o of tx.outputs.map(io)) {
      if (o.address === input.script.address) continue;
      const hash = keyHashOf(o.address);
      if (hash && parties.size > 0 && !parties.has(hash) && o.lovelace > 2_000_000n) {
        add("stranger", "warn", "Funds sent to an address that is not a party of the lock", `${ada(o.lovelace)} to ${o.address.slice(0, 16)}…. It may be a fee payer's change, or a theft.`);
      }
    }
    const cancel = time !== undefined && datums.every((d) => d.datum && time > d.datum.recoveryTime) && outputs.length === 0;
    events.push({ txHash: tx.hash, time, kind: cancel ? "cancel" : left > 0n ? "claim" : "spend", lovelace: left > 0n ? left : 0n, alerts });
  }

  events.sort((a, b) => (a.time ?? 0) - (b.time ?? 0));
  return {
    events,
    alerts: events.flatMap((e) => e.alerts),
    paused: timeline.at(-1)?.paused,
  };
}
