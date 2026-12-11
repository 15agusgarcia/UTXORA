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

  return {
    plugins: [react(), wasm(), nodePolyfills()],
    // The off-chain package is linked from ../off-chain: keep one copy of these.
    resolve: { dedupe: ["@meshsdk/core", "@contracts-library/meshjs"] },
    // The wasm packages use top-level await, which current browsers support.
    build: { target: "esnext" },
    optimizeDeps: { esbuildOptions: { target: "esnext" } },
    server: { port: 5173, proxy: { "/koios": koios }, fs: { allow: [".."] } },
    preview: { port: 5173, proxy: { "/koios": koios } },
  };
});
