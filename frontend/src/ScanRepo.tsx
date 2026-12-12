// Scan a public GitHub repository: paste its URL and Sentinel's Researcher
// reads its Aiken validators. It talks to the local scan API (vite.config.ts),
// which exists only on this machine's dev server. What it returns are
// hypotheses: nothing is executed, and nothing here confirms a vulnerability.

import { useCallback, useEffect, useRef, useState } from "react";

import { Icon } from "./Icon.js";
import { useT } from "./i18n.js";

type Hypothesis = {
  id: string;
  category: string;
  validator: string;
  location: { file: string; startLine: number; endLine: number; excerpt: string };
  explanation: string;
  conditions: string[];
  confidence?: "low" | "medium" | "high";
};
type Summary = {
  url: string;
  repository: string;
  commit: string;
  analyzedAt: string;
  license: { id?: string; kind: string };
  languages: string[];
  projects: { dir: string; name?: string; validators: string[] }[];
  research: { validatorFile: string; model: string; engine: string; hypotheses: Hypothesis[]; dropped: unknown[] }[];
  skipped: string[];
  errors: string[];
};
type Status = { state: "idle" | "running" | "done" | "error"; url?: string; slug?: string; log: string[]; engine?: string };
type Listed = { slug: string; repository: string; commit: string; analyzedAt: string; hypotheses: number };

const CATEGORY: Record<string, string> = {
  "datum-hijacking": "Datum Hijacking",
  "missing-utxo-auth": "Missing UTxO Authentication",
  "double-satisfaction": "Double Satisfaction",
  "unchecked-inputs": "Unchecked Inputs",
};
const CONFIDENCE: Record<string, string> = { high: "bad", medium: "warn", low: "good" };
const SAFE = /^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*$/;
const HEADERS = { "content-type": "application/json", "x-utxora": "scan" };

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(`/api/scan${path}`, init);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error((data as { error?: string }).error ?? `HTTP ${r.status}`);
  return data as T;
}

export function ScanRepo() {
  const tr = useT();
  const [url, setUrl] = useState("");
  const [max, setMax] = useState(5);
  const [status, setStatus] = useState<Status>({ state: "idle", log: [] });
  const [error, setError] = useState("");
  const [available, setAvailable] = useState<boolean>();
  const [listed, setListed] = useState<Listed[]>([]);
  const [summary, setSummary] = useState<Summary>();
  const wasRunning = useRef(false);

  const refresh = useCallback(async () => {
    try {
      const s = await api<Status>("/status");
      setStatus(s);
      setAvailable(true);
      setListed(await api<Listed[]>("/list"));
      return s;
    } catch {
      setAvailable(false);
    }
  }, []);
  const open = useCallback(async (slug: string) => {
    try {
      setSummary(await api<Summary>(`/result?slug=${encodeURIComponent(slug)}`));
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);
  // Poll while a scan runs; show its result when it ends.
  useEffect(() => {
    if (status.state === "running") {
      wasRunning.current = true;
      const t = setInterval(() => void refresh(), 2000);
      return () => clearInterval(t);
    }
    if (wasRunning.current && status.slug) {
      wasRunning.current = false;
      void open(status.slug);
    }
  }, [status.state, status.slug, refresh, open]);

  const start = async () => {
    setError("");
    setSummary(undefined);
    try {
      await api("", { method: "POST", headers: HEADERS, body: JSON.stringify({ url, max }) });
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const total = summary?.research.reduce((n, r) => n + r.hypotheses.length, 0) ?? 0;
  const link = (path: string) => (summary && SAFE.test(summary.repository) && /^[0-9a-f]{40}$/.test(summary.commit) ? `https://github.com/${summary.repository}/${path}` : undefined);

  return (
    <>
      <div className="scan-hero">
        <Icon name="import" size={28} />
        <div>
          <h3>{tr("Scan a repository")}</h3>
          <p>{tr("Paste the link of a public GitHub repository. Sentinel's Researcher reads its Aiken validators and proposes where they could be broken.")}</p>
        </div>
      </div>

      <section className="scan-notice">
        <p>
          <strong>{tr("These are suspicions, not findings.")}</strong>{" "}
          {tr("Nothing is executed and nothing is confirmed. If one holds, report it privately to the project, not in public. The results stay on this machine.")}
        </p>
      </section>

      {available === false && (
        <section>
          <h3>{tr("The scan needs the local server")}</h3>
          <p className="muted">
            {tr("Scanning runs on the local server, where Sentinel and your model session live. Start the app with `just -f frontend/Justfile dev` and open it from localhost.")}
          </p>
        </section>
      )}

      {available && (
        <section>
          <h3>{tr("Repository link")}</h3>
          <div className="scan-form">
            <input
              type="url"
              value={url}
              placeholder="https://github.com/owner/repo"
              onChange={(e) => setUrl(e.target.value)}
              disabled={status.state === "running"}
            />
            <label>
              {tr("Validators to read")}
              <select value={max} onChange={(e) => setMax(Number(e.target.value))} disabled={status.state === "running"}>
                {[1, 3, 5, 10].map((n) => (
                  <option key={n}>{n}</option>
                ))}
              </select>
            </label>
            <button className="primary" onClick={start} disabled={status.state === "running" || !url.trim()}>
              {status.state === "running" ? tr("Scanning…") : tr("Scan")}
            </button>
          </div>
          {error && <p className="error">{error}</p>}
          {status.log.length > 0 && (
            <details open={status.state === "running"}>
              <summary>{tr("Progress")}</summary>
              <pre className="scan-log">{status.log.join("\n")}</pre>
            </details>
          )}
          {status.state === "error" && <p className="error">{tr("The scan did not finish. See the progress above.")}</p>}
        </section>
      )}

      {summary && (
        <>
          <section>
            <h3>
              {summary.repository} <span className="verdict warn">{tr("Not executed")}</span>
            </h3>
            <div className="scan-facts">
              <div>
                <span className="muted">{tr("Scanned")}</span>
                <strong>{new Date(summary.analyzedAt).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}</strong>
              </div>
              <div>
                <span className="muted">{tr("Commit")}</span>
                <strong>
                  <code>{summary.commit.slice(0, 8)}</code>
                </strong>
              </div>
              <div>
                <span className="muted">{tr("License")}</span>
                <strong>{summary.license.id ?? summary.license.kind}</strong>
              </div>
              <div>
                <span className="muted">{tr("Validators read")}</span>
                <strong>
                  {summary.research.length} / {summary.projects.reduce((n, p) => n + p.validators.length, 0)}
                </strong>
              </div>
              <div>
                <span className="muted">{tr("Hypotheses")}</span>
                <strong>{total}</strong>
              </div>
            </div>
            {summary.errors.map((e) => (
              <p key={e} className="error">{e}</p>
            ))}
            {summary.skipped.length > 0 && (
              <details>
                <summary>{tr("{n} validators were not read", { n: summary.skipped.length })}</summary>
                <p className="muted">{tr("Only the number of validators you chose was read. Scan again with a higher number to read these.")}</p>
                <ul className="scan-skipped">
                  {summary.skipped.map((entry) => (
                    <li key={entry}>
                      <code>{entry.split(": ")[0]}</code>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </section>
          {summary.research.map((r) => (
            <section key={r.validatorFile}>
              <h3>
                <code>{r.validatorFile}</code>
              </h3>
              {r.hypotheses.length === 0 && <p className="muted">{tr("No hypothesis for this validator. That does not mean it is safe.")}</p>}
              {r.hypotheses.map((h) => {
                const href = link(`blob/${summary.commit}/${h.location.file}#L${h.location.startLine}-L${h.location.endLine}`);
                return (
                  <article key={h.id}>
                    <p>
                      {h.confidence && <span className={`verdict ${CONFIDENCE[h.confidence]}`}>{tr(h.confidence)}</span>}{" "}
                      <span className="verdict warn">{CATEGORY[h.category] ?? h.category}</span>{" "}
                      {href ? (
                        <a href={href} target="_blank" rel="noreferrer noopener">
                          {h.location.file}:{h.location.startLine}-{h.location.endLine}
                        </a>
                      ) : (
                        <code>{h.location.file}:{h.location.startLine}</code>
                      )}
                    </p>
                    <p>{h.explanation}</p>
                    <details>
                      <summary>{tr("Code and conditions")}</summary>
                      <pre>{h.location.excerpt}</pre>
                      <ul>
                        {h.conditions.map((c) => (
                          <li key={c}>{c}</li>
                        ))}
                      </ul>
                    </details>
                  </article>
                );
              })}
            </section>
          ))}
        </>
      )}

      {available && listed.length > 0 && (
        <section>
          <h3>{tr("Earlier scans on this machine")}</h3>
          {listed.map((l) => (
            <article key={l.slug}>
              <p>
                <button onClick={() => void open(l.slug)}>{l.repository}</button>{" "}
                <span className="muted">
                  {l.hypotheses} {tr("hypotheses")} · <code>{l.commit.slice(0, 8)}</code> · {new Date(l.analyzedAt).toLocaleString()}
                </span>
              </p>
            </article>
          ))}
        </section>
      )}
    </>
  );
}
