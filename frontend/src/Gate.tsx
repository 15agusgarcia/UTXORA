// The Security Gate's verdict on the last transaction, shown before it is signed.

import type { GateResult } from "utxora-off-chain";

import { useT } from "./i18n.js";

const MARK = { pass: "✓", fail: "✗", warn: "!", skip: "–" } as const;

export function GatePanel({ result, label }: { result: GateResult; label: string }) {
  const tr = useT();
  return (
    <section className={`gate ${result.allowed ? "gate-allowed" : "gate-blocked"}`}>
      <h2>
        {tr("Security Gate: {label} {state}", { label: tr(label), state: tr(result.allowed ? "allowed" : "blocked") })}
      </h2>
      <p>
        {result.allowed
          ? tr("Every rule of the protocol holds for this transaction. It was sent to your wallet to sign.")
          : tr("This transaction breaks a rule of the protocol. It was not sent to your wallet.")}{" "}
        <code>{result.txHash.slice(0, 16)}…</code>
      </p>
      <ul>
        {result.checks.map((c) => (
          <li key={c.id} className={`check check-${c.status}`}>
            <span className="mark" aria-label={c.status}>
              {MARK[c.status]}
            </span>
            <strong>{c.title}</strong>
            {c.invariant !== undefined && <span className="invariant">{tr("invariant {n}", { n: c.invariant })}</span>}
            <div className="detail">{c.detail}</div>
          </li>
        ))}
      </ul>
    </section>
  );
}
