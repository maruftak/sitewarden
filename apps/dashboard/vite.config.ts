import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

const API = process.env.API_ORIGIN ?? "http://127.0.0.1:8787";

export default defineConfig(({ mode, command }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  // The offline E2E build swaps Turnstile for a fixed token the mock verifier accepts.
  // A production build must never ship that seam.
  if (command === "build" && mode === "production" && env.VITE_TURNSTILE_MODE === "off") {
    throw new Error("VITE_TURNSTILE_MODE=off is not allowed in production builds");
  }
  return {
    plugins: [react(), tailwindcss()],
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
