import path from "node:path";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest(async () => ({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          ENVIRONMENT: "test",
          APP_ORIGIN: "https://app.test",
          ENCRYPTION_KEY: "test-encryption-key-test-encryption-key",
          MAIL_SINK_URL: "https://mail.test/mail",
          DOH_URL: "https://cloudflare-dns.com/dns-query",
          OWNER_EMAIL: "ops@app.test",
          TELEGRAM_BOT_TOKEN: "123:test",
          TEST_MIGRATIONS: await readD1Migrations(
            path.join(import.meta.dirname, "../../packages/db/migrations"),
          ),
        },
      },
    })),
  ],
  test: {
    coverage: {
      provider: "istanbul",
      include: ["src/**"],
      reporter: ["text-summary"],
      thresholds: { lines: 90, statements: 90, functions: 90, branches: 90 },
    },
    setupFiles: ["./test/setup.ts"],
  },
});
