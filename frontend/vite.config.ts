import { existsSync, readFileSync } from "node:fs";

import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type ProxyOptions } from "vite";
import { nodePolyfills } from "vite-plugin-node-polyfills";
import wasm from "vite-plugin-wasm";

export default defineConfig(({ mode }) => {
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
      __CHAIN_SOURCE__: JSON.stringify(demeter ? "demeter" : "koios"),
      __OGMIOS__: JSON.stringify(Boolean(ogmios)),
    },
    plugins: [react(), wasm(), nodePolyfills()],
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
