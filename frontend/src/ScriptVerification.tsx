// Script Verification: the chain of evidence from the source code to the
// script your instance uses. The record comes from `just provenance`; the
// checks that can be repeated here, in the browser, are repeated.

import { useEffect, useState } from "react";
import { TxBuilder } from "@meshsdk/core";
import { bundledBlueprint, pausableVestingScript, ProtocolSettings, type SettingsDeployment } from "utxora-off-chain";

import provenance from "../../reports/sentinel/provenance.json";
import { NETWORK, orEmpty, type Provider } from "./chain.js";
import { useT } from "./i18n.js";

const sha256 = async (text: string) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

type Check = { ok: boolean | undefined; title: string; detail: string };

const short = (h: string) => `${h.slice(0, 10)}…${h.slice(-8)}`;

export function ScriptVerification({ provider }: { provider: Provider }) {
  const tr = useT();
  const [bundle, setBundle] = useState<Check>();
  const [deployed, setDeployed] = useState<Check>();

  // 1. The code this app carries is the code the record describes.
  useEffect(() => {
    void (async () => {
      if (!bundledBlueprint) return setBundle({ ok: false, title: "", detail: "no blueprint bundled" });
      let same = 0;
      for (const v of provenance.blueprint.validators) {
        const mine = bundledBlueprint.validators.find((b) => b.title === v.title);
        if (mine && (await sha256(mine.compiledCode)) === v.compiledCodeSha256) same++;
      }
      const total = provenance.blueprint.validators.length;
      setBundle({ ok: same === total, title: "", detail: `${same}/${total}` });
    })();
  }, []);

  // 2. The address of your instance is derived from that code.
  useEffect(() => {
    void (async () => {
      try {
        const raw = localStorage.getItem("utxora.settings");
        if (!raw) return setDeployed({ ok: undefined, title: "", detail: "" });
        const deployment = JSON.parse(raw) as SettingsDeployment;
        const settings = new ProtocolSettings({ provider, network: NETWORK, deployment, wallet: undefined as never });
        const script = pausableVestingScript(new TxBuilder({ network: NETWORK, provider }), settings.ref);
        const utxos = await orEmpty(provider.fetchAddressUTxOs(script.address));
        setDeployed({ ok: true, title: script.hash, detail: `${script.address}|${utxos.length}` });
      } catch (e) {
        setDeployed({ ok: false, title: "", detail: e instanceof Error ? e.message : String(e) });
      }
    })();
  }, [provider]);

  const mark = (ok?: boolean) => (ok === undefined ? "–" : ok ? "✓" : "✗");
  const cls = (ok?: boolean) => (ok === undefined ? "check-skip" : ok ? "check-pass" : "check-fail");
  const vesting = provenance.blueprint.validators.find((v) => v.title === provenance.deployedValidator);
  const repro = provenance.reproducibleBuild as { checked: boolean; identical?: boolean; reason?: string };
  const [address, locks] = (deployed?.detail ?? "").split("|");

  return (
    <>
      <p className="muted">
        {tr("The chain of evidence from the source code to the script your instance uses. Each step can be checked, and the ones this page can repeat in your browser are repeated now.")}
      </p>
      <section className="gate">
        <ul>
          <li className={`check ${cls(true)}`}>
            <span className="mark">✓</span>
            <strong>{tr("1. Source code")}</strong>
            <div className="detail">
              {tr("{n} files of the on-chain project, with one combined hash.", { n: provenance.source.files.length })}{" "}
              <code>{short(provenance.source.treeSha256)}</code>
              <br />
              {tr("Commit")} <code>{provenance.repository.commit.slice(0, 8)}</code>
              {provenance.repository.onChainModified && ` · ${tr("with changes not yet committed")}`}
            </div>
          </li>
          <li className={`check ${cls(repro.checked ? repro.identical : undefined)}`}>
            <span className="mark">{mark(repro.checked ? repro.identical : undefined)}</span>
            <strong>{tr("2. Reproducible build")}</strong>
            <div className="detail">
              {repro.checked
                ? repro.identical
                  ? tr("The project was compiled again from scratch with {compiler} and produced the same script hashes.", { compiler: `${provenance.compiler.name} ${provenance.compiler.version}` })
                  : tr("Compiling again produced different script hashes.")
                : tr("Not checked: {reason}", { reason: repro.reason ?? "" })}
            </div>
          </li>
          <li className={`check ${cls(bundle?.ok)}`}>
            <span className="mark">{mark(bundle?.ok)}</span>
            <strong>{tr("3. The code in this app")}</strong>
            <div className="detail">
              {bundle
                ? tr("{n} compiled validators in this app match the record (hashed here, in your browser).", { n: bundle.detail })
                : tr("Checking…")}
              {vesting && (
                <>
                  <br />
                  {tr("Vesting validator")} <code>{short(vesting.hash)}</code>
                </>
              )}
            </div>
          </li>
          <li className={`check ${cls(deployed?.ok)}`}>
            <span className="mark">{mark(deployed?.ok)}</span>
            <strong>{tr("4. Your deployed instance")}</strong>
            <div className="detail">
              {deployed === undefined
                ? tr("Checking…")
                : deployed.ok === undefined
                  ? tr("No instance deployed from this browser yet. Deploy one in Vesting to check it here.")
                  : deployed.ok
                    ? tr("The script of your instance is that code with your pause switch applied. It holds {n} lock(s).", { n: locks })
                    : deployed.detail}
              {deployed?.ok && (
                <>
                  <br />
                  {tr("Script hash")} <code>{short(deployed.title)}</code>
                  <br />
                  <code>{address}</code>
                </>
              )}
            </div>
          </li>
        </ul>
        <p className="muted">
          {tr("What this does not prove: that nobody changed the source after the record was made. Regenerate it with `just provenance` and compare.")}{" "}
          {tr("Generated")} {new Date(provenance.generatedAt).toLocaleString()}.
        </p>
      </section>
      <section>
        <h3>{tr("Compiled scripts")}</h3>
        <dl>
          {provenance.blueprint.validators.map((v) => (
            <div key={v.title} style={{ display: "contents" }}>
              <dt>{v.title}</dt>
              <dd><code>{v.hash}</code></dd>
            </div>
          ))}
        </dl>
      </section>
    </>
  );
}
