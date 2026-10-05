import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"]],
  use: {
    baseURL: "http://localhost:4173",
    trace: "retain-on-failure",
  },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"] } },
    { name: "webkit", use: { ...devices["Desktop Safari"] } },
    { name: "mobile", use: { ...devices["Pixel 7"] } },
  ],
  webServer: [
    {
      command: "node --experimental-strip-types mock-world.ts",
      url: "http://127.0.0.1:8025/health",
      reuseExistingServer: false,
    },
    {
      command: "./start-api.sh",
      url: "http://127.0.0.1:8787/api/health",
      reuseExistingServer: false,
      timeout: 120_000,
    },
    {
      command: "./start-ingest.sh",
      url: "http://127.0.0.1:8788/health",
      reuseExistingServer: false,
      timeout: 180_000,
    },
    {
      command:
        "pnpm --dir ../apps/dashboard exec vite build --mode e2e && pnpm --dir ../apps/dashboard exec vite preview --mode e2e",
      url: "http://localhost:4173",
      reuseExistingServer: false,
      timeout: 120_000,
      env: { VITE_TURNSTILE_MODE: "off" },
    },
    {
      // Marketing site; its free tools call the local API.
      command: "pnpm --dir ../apps/site build && pnpm --dir ../apps/site preview",
      url: "http://127.0.0.1:4321",
      reuseExistingServer: false,
      timeout: 180_000,
      env: { PUBLIC_APP_ORIGIN: "http://127.0.0.1:8787", SITE_URL: "http://127.0.0.1:4321" },
    },
  ],
});
