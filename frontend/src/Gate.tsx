// The Security Gate's verdict on the last transaction, shown before it is signed.

import type { GateResult } from "utxora-off-chain";

const MARK = { pass: "✓", fail: "✗", warn: "!", skip: "–" } as const;

export function GatePanel({ result, label }: { result: GateResult; label: string }) {
  return (
    <section className={`gate ${result.allowed ? "gate-allowed" : "gate-blocked"}`}>
      <h2>
        Security Gate: {label} {result.allowed ? "allowed" : "blocked"}
      </h2>
      <p>
        {result.allowed
          ? "Every rule of the protocol holds for this transaction. It was sent to your wallet to sign."
          : "This transaction breaks a rule of the protocol. It was not sent to your wallet."}{" "}
        <code>{result.txHash.slice(0, 16)}…</code>
      </p>
      <ul>
        {result.checks.map((c) => (
          <li key={c.id} className={`check check-${c.status}`}>
            <span className="mark" aria-label={c.status}>
              {MARK[c.status]}
            </span>
            <strong>{c.title}</strong>
            {c.invariant !== undefined && <span className="invariant">invariant {c.invariant}</span>}
            <div className="detail">{c.detail}</div>
          </li>
        ))}
      </ul>
    </section>
  );
}
