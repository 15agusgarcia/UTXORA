import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { join, resolve } from "node:path";

import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type ProxyOptions } from "vite";
import { nodePolyfills } from "vite-plugin-node-polyfills";
import wasm from "vite-plugin-wasm";

export default defineConfig(({ mode }) => {
  // `vite build --mode pages` makes the hosted site (GitHub Pages): static
  // files only, so no proxy, no keys, no node evaluation and no scan API. The
  // browser calls Koios Preprod itself.
  const hosted = mode === "pages";
  // No VITE_ prefix: the token stays in this server and never reaches the bundle.
  const serverToken = (loadEnv(mode, process.cwd(), "").KOIOS_TOKEN ?? "").trim();

  // The browser talks to /koios; this server forwards to Koios Preprod. A token
  // typed in the app wins over KOIOS_TOKEN; with neither, Koios' public tier.
  const koios: ProxyOptions = {
    target: "https://preprod.koios.rest",
    changeOrigin: true,
    rewrite: (path) => path.replace(/^\/koios/, "/api/v1"),
    configure: (proxy) => {
      proxy.on("proxyReq", (request, incoming) => {
        const sent = (incoming.headers.authorization ?? "").replace(/^Bearer\s*/, "");
        const token = sent && sent !== "undefined" ? sent : serverToken;
        if (token) request.setHeader("authorization", `Bearer ${token}`);
        else request.removeHeader("authorization");
        request.removeHeader("origin");
      });
    },
  };

  // A Demeter Blockfrost port (../.env.demeter, see off-chain/.env.example) wins
  // over Koios. The browser calls /blockfrost and this server adds the port's
  // key, so the key never reaches the bundle.
  const demeter = demeterPort("../.env.demeter");
  const proxy: Record<string, ProxyOptions> = { "/koios": koios };
  if (demeter) {
    proxy["/blockfrost"] = {
      target: demeter.url,
      changeOrigin: true,
      rewrite: (path) => path.replace(/^\/blockfrost/, ""),
      configure: (p) => {
        p.on("proxyReq", (request) => {
          request.setHeader("dmtr-api-key", demeter.key);
          request.removeHeader("origin");
        });
      },
    };
  }

  // The Security Gate asks a Preprod node (Ogmios) to evaluate a transaction
  // before it is signed. Same pattern: this server adds the port's key.
  const ogmios = demeterPort("../.env.demeter", "OGMIOS");
  if (ogmios) {
    proxy["/ogmios"] = {
      target: ogmios.url,
      changeOrigin: true,
      rewrite: () => "/",
      configure: (p) => {
        p.on("proxyReq", (request) => {
          request.setHeader("dmtr-api-key", ogmios.key);
          request.removeHeader("origin");
        });
      },
    };
  }

  return {
    // Not secrets: only which services the app should use.
    define: {
      __CHAIN_SOURCE__: JSON.stringify(demeter && !hosted ? "demeter" : "koios"),
      __OGMIOS__: JSON.stringify(Boolean(ogmios) && !hosted),
      __HOSTED__: JSON.stringify(hosted),
    },
    // GitHub Pages serves a project site under the repository name.
    base: hosted ? "/UTXORA/" : "/",
    plugins: [react(), wasm(), nodePolyfills(), scanApi()],
    // The off-chain package is linked from ../off-chain: keep one copy of these.
    resolve: { dedupe: ["@meshsdk/core", "@contracts-library/meshjs"] },
    // The wasm packages use top-level await, which current browsers support.
    build: { target: "esnext" },
    optimizeDeps: { esbuildOptions: { target: "esnext" } },
    server: { port: 5173, proxy, fs: { allow: [".."] } },
    preview: { port: 5173, proxy },
  };
});

/** The Preprod Blockfrost port in a Demeter agent-registration file, if any. */
function demeterPort(path: string, kind: "BLOCKFROST" | "OGMIOS" = "BLOCKFROST"): { url: string; key: string } | undefined {
  if (!existsSync(path)) return undefined;
  const vars = Object.fromEntries(
    readFileSync(path, "utf-8")
      .split("\n")
      .map((line) => line.match(/^([A-Z0-9_]+)=(.*)$/))
      .filter((m): m is RegExpMatchArray => m !== null)
      .map((m) => [m[1], m[2]!.trim().replace(/^"(.*)"$/, "$1")]),
  );
  const url = vars[`DEMETER_${kind}_PREPROD_URL`];
  const key = vars[`DEMETER_${kind}_PREPROD_KEY`];
  // Ogmios answers JSON-RPC over HTTP too: the Security Gate only needs that.
  return url && key ? { url: url.replace(/^ws/, "http"), key } : undefined;
}

// ---------------------------- Repository scan API -----------------------------
// Lets the Security Center scan a public GitHub repository with Sentinel's
// Researcher (`just sentinel-repo`). It exists only on the local dev/preview
// server: it is not part of the built site, and refuses anything that does not
// come from this machine. Nothing from the repository is run; it is cloned and
// read (see spec/sentinel.md, "External repositories"). Results stay in
// reports/sentinel/external/, which is git-ignored on purpose.

const REPO_URL = /^https:\/\/github\.com\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}(\/tree\/[A-Za-z0-9._/-]{1,200})?$/;
const SLUG = /^[A-Za-z0-9][A-Za-z0-9._-]*__[A-Za-z0-9][A-Za-z0-9._-]*$/;
const LOCAL = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);

type Job = { state: "idle" | "running" | "done" | "error"; url?: string; slug?: string; startedAt?: number; exitCode?: number | null; log: string[] };

function scanApi() {
  const root = resolve(process.cwd(), "..");
  const external = join(root, "reports/sentinel/external");
  let job: Job = { state: "idle", log: [] };
  let child: ChildProcess | undefined;

  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.statusCode = status;
    res.setHeader("content-type", "application/json");
    res.setHeader("cache-control", "no-store");
    res.end(JSON.stringify(body));
  };
  const engine = () => (process.env.ANTHROPIC_API_KEY ? "api" : "claude-code");
  /** This machine only, and a page served by this server: no other site can call it. */
  const trusted = (req: IncomingMessage) => {
    const host = (req.headers.host ?? "").replace(/:\d+$/, "");
    const origin = req.headers.origin;
    return (
      LOCAL.has(req.socket.remoteAddress ?? "") &&
      (host === "localhost" || host === "127.0.0.1") &&
      (origin === undefined || origin === `http://${req.headers.host}`)
    );
  };
  const body = (req: IncomingMessage) =>
    new Promise<string>((ok, fail) => {
      let text = "";
      req.on("data", (c) => {
        text += c;
        if (text.length > 2000) fail(new Error("request too large"));
      });
      req.on("end", () => ok(text));
      req.on("error", fail);
    });
  const summaries = () =>
    existsSync(external)
      ? readdirSync(external)
          .filter((d) => SLUG.test(d) && existsSync(join(external, d, "summary.json")))
          .map((slug) => {
            const s = JSON.parse(readFileSync(join(external, slug, "summary.json"), "utf-8"));
            return {
              slug,
              repository: s.repository as string,
              commit: s.commit as string,
              analyzedAt: s.analyzedAt as string,
              hypotheses: (s.research ?? []).reduce((n: number, r: { hypotheses: unknown[] }) => n + r.hypotheses.length, 0) as number,
            };
          })
          .sort((a, b) => b.analyzedAt.localeCompare(a.analyzedAt))
      : [];

  const handler = async (req: IncomingMessage, res: ServerResponse, next: () => void) => {
    const url = new URL(req.url ?? "/", "http://local");
    if (!url.pathname.startsWith("/api/scan")) return next();
    if (!trusted(req)) return send(res, 403, { error: "the scan API only answers this machine" });

    if (req.method === "GET" && url.pathname === "/api/scan/status") {
      return send(res, 200, { ...job, log: job.log.slice(-200), engine: engine() });
    }
    if (req.method === "GET" && url.pathname === "/api/scan/list") return send(res, 200, summaries());
    if (req.method === "GET" && url.pathname === "/api/scan/result") {
      const slug = url.searchParams.get("slug") ?? "";
      const file = join(external, slug, "summary.json");
      if (!SLUG.test(slug) || !existsSync(file)) return send(res, 404, { error: "no such scan" });
      return send(res, 200, JSON.parse(readFileSync(file, "utf-8")));
    }
    if (req.method === "POST" && url.pathname === "/api/scan") {
      // A header a web page cannot add to a cross-site request without a preflight.
      if (req.headers["x-utxora"] !== "scan") return send(res, 400, { error: "missing header" });
      if (job.state === "running") return send(res, 409, { error: "a scan is already running" });
      let input: { url?: unknown; max?: unknown };
      try {
        input = JSON.parse(await body(req));
      } catch {
        return send(res, 400, { error: "invalid request" });
      }
      const target = typeof input.url === "string" ? input.url.trim() : "";
      if (!REPO_URL.test(target) || target.split("/").includes("..")) {
        return send(res, 400, { error: "only https://github.com/<owner>/<repo> URLs are supported" });
      }
      const max = Math.min(10, Math.max(1, Number.isInteger(input.max) ? (input.max as number) : 5));
      const [owner, repo] = new URL(target).pathname.split("/").filter(Boolean);
      job = { state: "running", url: target, slug: `${owner}__${repo!.replace(/\.git$/, "")}`, startedAt: Date.now(), log: [] };
      // No shell: the URL is one argument, and tsx runs Sentinel's own script.
      child = spawn("npx", ["tsx", "src/sentinel/repo-cli.ts", target, "--max", String(max)], { cwd: join(root, "off-chain"), env: process.env });
      const take = (chunk: Buffer) => {
        for (const line of chunk.toString().split("\n")) if (line.trim()) job.log.push(line.slice(0, 400));
      };
      child.stdout?.on("data", take);
      child.stderr?.on("data", take);
      const timer = setTimeout(() => child?.kill(), 20 * 60 * 1000);
      child.on("close", (code) => {
        clearTimeout(timer);
        job.exitCode = code;
        job.state = code === 0 ? "done" : "error";
      });
      child.on("error", (e) => {
        clearTimeout(timer);
        job.log.push(String(e));
        job.state = "error";
      });
      return send(res, 202, { started: true });
    }
    return send(res, 404, { error: "not found" });
  };

  return {
    name: "utxora-scan-api",
    configureServer(server: { middlewares: { use: (fn: typeof handler) => void } }) {
      server.middlewares.use(handler);
    },
    configurePreviewServer(server: { middlewares: { use: (fn: typeof handler) => void } }) {
      server.middlewares.use(handler);
    },
  };
}
