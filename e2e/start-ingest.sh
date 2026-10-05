#!/bin/sh
# Ingest Worker for E2E: same local D1 as the API, D1 traffic mirror on (local only).
set -e
cd "$(dirname "$0")/../apps/ingest"
# The API script recreates the database; wait until it is up.
for _ in $(seq 1 120); do
  curl -sf http://127.0.0.1:8787/api/health >/dev/null 2>&1 && break
  sleep 1
done
exec pnpm exec wrangler dev --port 8788 --ip 127.0.0.1 --persist-to ../../e2e/.state --show-interactive-dev-session=false \
  --var ENVIRONMENT:test \
  --var DEV_TRAFFIC_MIRROR:1 \
  --var DOH_URL:http://127.0.0.1:8025/dns-query \
  --var ENCRYPTION_KEY:e2e-encryption-key-e2e-encryption-key-0123 \
  --var TELEGRAM_BOT_TOKEN:e2e-bot-token \
  --var TELEGRAM_API_URL:http://127.0.0.1:8025/telegram \
  --var APP_ORIGIN:http://localhost:4173
