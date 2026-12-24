import { createHash } from "node:crypto";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type Plugin } from "vite";
import { buildConnectors, contentType, type Connectors } from "../../connectors/src/index.ts";
import { buildSnippet } from "../../packages/snippet/src/build-lib.ts";

/** Versioned path: a new snippet version gets a new file, so pinned SRI hashes never break. */
const SNIPPET_PATH = "/s/v1.js";

/**
 * Builds the browser snippet and serves it from the dashboard's static assets
 * (Pages: unlimited and free, ADR 0004 §1). Publishes its SRI hash to the app.
 */
function snippetPlugin(ingestUrl: string): Plugin {
  let code = "";
  return {
    name: "sitewarden-snippet",
    async config() {
      code = await buildSnippet(ingestUrl);
      const sri = `sha384-${createHash("sha384").update(code).digest("base64")}`;
      return {
        define: {
          __SNIPPET_PATH__: JSON.stringify(SNIPPET_PATH),
          __SNIPPET_SRI__: JSON.stringify(sri),
          __INGEST_URL__: JSON.stringify(ingestUrl),
        },
      };
    },
    configureServer(server) {
      server.middlewares.use(SNIPPET_PATH, (_req, res) => {
        res.setHeader("content-type", "text/javascript; charset=utf-8");
        res.setHeader("access-control-allow-origin", "*");
        res.end(code);
      });
    },
    generateBundle() {
      this.emitFile({ type: "asset", fileName: SNIPPET_PATH.slice(1), source: code });
    },
  };
}

/**
 * Builds what people install on their websites (WordPress plugin, Cloudflare
 * Worker, Node.js package) and serves it from /connectors/, so the Connect
 * page always offers the version that matches this dashboard.
 */
function connectorsPlugin(): Plugin {
  let built: Connectors;
  return {
    name: "sitewarden-connectors",
    async config() {
      built = await buildConnectors();
      return { define: { __CONNECTORS__: JSON.stringify(built.manifest) } };
    },
    configureServer(server) {
      server.middlewares.use("/connectors", (req, res, next) => {
        const name = (req.url ?? "").slice(1).split("?")[0] ?? "";
        const data = built.files.get(name);
        if (!data) return next();
        res.setHeader("content-type", contentType(name));
        res.end(data);
      });
    },
    generateBundle() {
      for (const [name, data] of built.files)
        this.emitFile({ type: "asset", fileName: `connectors/${name}`, source: data });
    },
  };
}

const API = process.env.API_ORIGIN ?? "http://127.0.0.1:8787";

export default defineConfig(({ mode, command }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  // The offline E2E build swaps Turnstile for a fixed token the mock verifier accepts.
  // A production build must never ship that seam.
  if (command === "build" && mode === "production" && env.VITE_TURNSTILE_MODE === "off") {
    throw new Error("VITE_TURNSTILE_MODE=off is not allowed in production builds");
  }
  // Where the snippet sends beacons. Local and E2E default to the local ingest Worker.
  const ingestUrl =
    env.VITE_INGEST_URL ?? (mode === "production" ? "" : "http://127.0.0.1:8788/v1/collect");
  return {
    plugins: [react(), tailwindcss(), snippetPlugin(ingestUrl), connectorsPlugin()],
    server: { port: 5173, strictPort: true, proxy: { "/api": API } },
    preview: { port: 4173, strictPort: true, proxy: { "/api": API } },
    build: { target: "es2022", sourcemap: false },
    test: {
      coverage: {
        provider: "istanbul",
        include: ["src/lib/**"],
        exclude: ["src/lib/auth-client.ts", "**/*.test.*"],
        reporter: ["text-summary"],
        thresholds: { lines: 80, statements: 80 },
      },
      environment: "happy-dom",
      include: ["src/**/*.test.{ts,tsx}"],
    },
  };
});
