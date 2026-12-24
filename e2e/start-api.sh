#!/bin/sh
# Fresh local D1 for every E2E run, then the API Worker with test-only seams.
set -e
cd "$(dirname "$0")/../apps/api"
STATE="../../e2e/.state"
rm -rf "$STATE"
pnpm exec wrangler d1 migrations apply sitewarden-db --local --persist-to "$STATE" >/dev/null
exec pnpm exec wrangler dev --port 8787 --ip 127.0.0.1 --persist-to "$STATE" --show-interactive-dev-session=false \
  --var ENVIRONMENT:test \
  --var APP_ORIGIN:http://localhost:4173 \
  --var BETTER_AUTH_SECRET:e2e-secret-e2e-secret-e2e-secret-0123456 \
  --var TURNSTILE_SECRET_KEY:e2e \
  --var TURNSTILE_VERIFY_URL:http://127.0.0.1:8025/siteverify \
  --var EMAIL_TRANSPORT:sink \
  --var MAIL_SINK_URL:http://127.0.0.1:8025/mail \
  --var DOH_URL:http://127.0.0.1:8025/dns-query \
  --var GOOGLE_CLIENT_ID:e2e-google-client \
  --var GOOGLE_CLIENT_SECRET:e2e-google-secret \
  --var GITHUB_CLIENT_ID:e2e-github-client \
  --var GITHUB_CLIENT_SECRET:e2e-github-secret \
  --var ENCRYPTION_KEY:e2e-encryption-key-e2e-encryption-key-0123 \
  --var TELEGRAM_BOT_TOKEN:e2e-bot-token \
  --var TELEGRAM_API_URL:http://127.0.0.1:8025/telegram \
  --var SITE_ORIGIN:http://127.0.0.1:4321
