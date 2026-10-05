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
          BETTER_AUTH_SECRET: "test-secret-test-secret-test-secret-0123",
          TURNSTILE_SECRET_KEY: "1x0000000000000000000000000000000AA",
          TURNSTILE_VERIFY_URL: "https://turnstile.test/siteverify",
          EMAIL_TRANSPORT: "sink",
          MAIL_SINK_URL: "https://mail.test/mail",
          DOH_URL: "https://cloudflare-dns.com/dns-query",
          ENCRYPTION_KEY: "test-encryption-key-test-encryption-key",
          TELEGRAM_BOT_TOKEN: "123:test",
          OPERATOR_EMAILS: "operator@app.test",
          SITE_ORIGIN: "https://site.test",
          GOOGLE_CLIENT_ID: "google-client-id",
          GOOGLE_CLIENT_SECRET: "google-client-secret",
          GITHUB_CLIENT_ID: "github-client-id",
          GITHUB_CLIENT_SECRET: "github-client-secret",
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
      thresholds: { lines: 90, statements: 90, functions: 90, branches: 85 },
    },
    setupFiles: ["./test/setup.ts"],
  },
});
