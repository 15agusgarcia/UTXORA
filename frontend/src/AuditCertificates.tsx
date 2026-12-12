// Audit Certificates: the signed record of the last audit, checked here in the
// browser, and a button to record its hash on Cardano from the user's wallet.

import { useEffect, useState } from "react";
import { TxBuilder } from "@meshsdk/core";
import { message } from "@meshsdk/core";

import certificateRaw from "../../reports/sentinel/audit-certificate.json?raw";
import attacksRaw from "../../reports/sentinel/lab-results.json?raw";
import provenanceRaw from "../../reports/sentinel/provenance.json?raw";
import reportRaw from "../../reports/sentinel/agents/security-report.json?raw";
import { NETWORK, type Provider, type Wallet } from "./chain.js";
import { useT } from "./i18n.js";

const certificate = JSON.parse(certificateRaw);

// Same rule as the generator: keys sorted at every level, no whitespace.
const canonical = (v: unknown): string =>
  Array.isArray(v)
    ? `[${v.map(canonical).join(",")}]`
    : v && typeof v === "object"
      ? `{${Object.keys(v as object)
          .sort()
          .map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`)
          .join(",")}}`
      : JSON.stringify(v);

const bytes = (s: string) => new TextEncoder().encode(s) as Uint8Array<ArrayBuffer>;
const hex = (b: ArrayBuffer | Uint8Array) =>
  [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));
const sha256 = async (s: string | Uint8Array<ArrayBuffer>) =>
  hex(await crypto.subtle.digest("SHA-256", typeof s === "string" ? bytes(s) : s));

type Outcome = boolean | undefined; // undefined: could not be checked here
type Checks = { hash: Outcome; signature: Outcome; signatureNote: string; evidence: Record<string, boolean> };

async function verify(): Promise<Checks> {
  const body = bytes(canonical(certificate.body));
  const hash = (await sha256(body)) === certificate.hash;
  let signature: Outcome;
  let signatureNote = "";
  try {
    const key = await crypto.subtle.importKey("raw", unhex(certificate.signature.publicKey), { name: "Ed25519" }, false, ["verify"]);
    signature = await crypto.subtle.verify({ name: "Ed25519" }, key, unhex(certificate.signature.value), body);
  } catch (e) {
    signature = undefined;
    signatureNote = e instanceof Error ? e.message : String(e);
  }
  const files: Record<string, string> = {
    securityReport: reportRaw,
    attackResults: attacksRaw,
    provenance: provenanceRaw,
  };
  const evidence: Record<string, boolean> = {};
  for (const [name, text] of Object.entries(files)) {
    evidence[name] = (await sha256(text)) === certificate.body.evidence[name].sha256;
  }
  return { hash, signature, signatureNote, evidence };
}

const ANCHOR_KEY = `utxora.anchor.${certificate.hash}`;
const mark = (ok: Outcome) => (ok === undefined ? "–" : ok ? "✓" : "✗");
const cls = (ok: Outcome) => (ok === undefined ? "check-skip" : ok ? "check-pass" : "check-fail");

export function AuditCertificates({ provider, wallet }: { provider: Provider; wallet?: Wallet }) {
  const tr = useT();
  const [checks, setChecks] = useState<Checks>();
  const [anchor, setAnchor] = useState(() => {
    try {
      return localStorage.getItem(ANCHOR_KEY) ?? "";
    } catch {
      return "";
    }
  });
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => void verify().then(setChecks), []);

  const b = certificate.body;
  const r = b.results;
  const allEvidence = checks && Object.values(checks.evidence).every(Boolean);

  const download = () => {
    const url = URL.createObjectURL(new Blob([certificateRaw], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `utxora-audit-certificate-${certificate.hash.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const record = async () => {
    if (!wallet) return;
    setBusy(true);
    setStatus(tr("Building the transaction…"));
    try {
      const built = await new TxBuilder({ network: NETWORK, provider }).build(
        message({ text: ["UTXORA audit certificate", certificate.hash] }),
        { payer: wallet.api },
      );
      await built.sign();
      await built.submit();
      localStorage.setItem(ANCHOR_KEY, built.txHash);
      setAnchor(built.txHash);
      setStatus(tr("Submitted. It will be on the chain in about a minute."));
    } catch (e) {
      setStatus(tr("Failed: {error}", { error: e instanceof Error ? e.message : JSON.stringify(e) }));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <p className="muted">
        {tr("A signed record of one audit: which code was analysed, which attacks ran, what they returned and which files back it. Anyone can check it without trusting this page.")}
      </p>

      <div className="stats">
        <div className="stat">
          <div className="label">{tr("Findings")}</div>
          <div className="value">{r.findings.total}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("Fixes verified")}</div>
          <div className="value ok">{r.findings.fixesVerified}/{r.findings.total}</div>
        </div>
        <div className="stat">
          <div className="label">{tr("Attacks on UTXORA vesting")}</div>
          <div className="value ok">{r.attacks.onUtxoraVesting.rejected}/{r.attacks.onUtxoraVesting.total} {tr("rejected")}</div>
        </div>
      </div>

      <section className="gate">
        <h3>{tr("Verification")}</h3>
        <ul>
          <li className={`check ${cls(checks?.hash)}`}>
            <span className="mark">{mark(checks?.hash)}</span>
            <strong>{tr("The certificate's hash matches its content")}</strong>
            <div className="detail"><code>{certificate.hash}</code></div>
          </li>
          <li className={`check ${cls(checks?.signature)}`}>
            <span className="mark">{mark(checks?.signature)}</span>
            <strong>{tr("The signature is valid")}</strong>
            <div className="detail">
              Ed25519 · {tr("key")} <code>{certificate.signature.keyId}</code>
              {checks?.signature === undefined && checks && (
                <>
                  <br />
                  {tr("This browser could not check it ({reason}). Try a recent Chrome, Firefox or Safari.", { reason: checks.signatureNote })}
                </>
              )}
            </div>
          </li>
          <li className={`check ${cls(checks ? allEvidence : undefined)}`}>
            <span className="mark">{mark(checks ? allEvidence : undefined)}</span>
            <strong>{tr("The evidence files are the ones signed")}</strong>
            <div className="detail">
              {checks
                ? Object.entries(checks.evidence)
                    .map(([name, ok]) => `${ok ? "✓" : "✗"} ${b.evidence[name].file}`)
                    .join("  ·  ")
                : tr("Checking…")}
            </div>
          </li>
        </ul>
        <p className="muted">
          {tr("The signature proves whoever holds the key issued this certificate, not who that is. Compare the key with one you trust, or look for its hash on Cardano below.")}
        </p>
      </section>

      <section>
        <h3>{tr("What was certified")}</h3>
        <dl>
          <dt>{tr("Code")}</dt>
          <dd>
            commit <code>{b.subject.commit.slice(0, 8)}</code> · {tr("source")} <code>{b.subject.sourceTreeSha256.slice(0, 16)}…</code>
          </dd>
          <dt>{tr("Vesting validator")}</dt>
          <dd><code>{b.subject.deployedValidator.hash}</code></dd>
          <dt>{tr("Compiler")}</dt>
          <dd>{b.subject.compiler.name} {b.subject.compiler.version}</dd>
          <dt>{tr("Agents")}</dt>
          <dd>{b.method.model} · {b.method.engine}</dd>
          <dt>{tr("Issued")}</dt>
          <dd>{new Date(b.issuedAt).toLocaleString()}</dd>
        </dl>
        <h4>{tr("UTXORA vesting under attack")}</h4>
        {r.utxoraVesting.map((a: { id: string; title: string; verdict: string }) => (
          <p key={a.id}>
            <span className={`verdict ${a.verdict === "Rejected" ? "good" : "bad"}`}>{a.verdict}</span> {a.title}
          </p>
        ))}
        <h4>{tr("Limits")}</h4>
        <ul>
          {b.limitations.map((l: string) => (
            <li key={l} className="muted">{l}</li>
          ))}
        </ul>
      </section>

      <section>
        <h3>{tr("Record it on Cardano")}</h3>
        <p className="muted">
          {tr("Writes the certificate's hash in a transaction (a short CIP-20 message), so the date and the exact content cannot be disputed later. It costs only the network fee.")}
        </p>
        {anchor ? (
          <p>
            ✓ {tr("Recorded in")}{" "}
            <a href={`https://preprod.cardanoscan.io/transaction/${anchor}`} target="_blank" rel="noreferrer">
              <code>{anchor.slice(0, 16)}…</code>
            </a>
          </p>
        ) : (
          <button className="primary" disabled={!wallet || busy} onClick={record}>
            {tr("Record the hash on Cardano")}
          </button>
        )}
        {!wallet && !anchor && <p className="muted">{tr("Connect your wallet in Vesting first.")}</p>}
        {status && <p className="status" role="status">{status}</p>}
        <button onClick={download}>{tr("Download the certificate")}</button>
      </section>
    </>
  );
}
