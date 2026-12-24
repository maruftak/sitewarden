# Deploying

Everything runs on Cloudflare's free plan. Staging deploys after CI passes on `main`; production deploys on a version tag (`v1.0.0`). Both are off until you set the repository variable `DEPLOY_ENABLED` to `true`.

## 1. Cloudflare resources (once per environment)

Run from `apps/api` with `--env staging`, then again for `production`. Keep data in the EU (SPEC §12).

```sh
pnpm exec wrangler d1 create sitewarden-db-staging --jurisdiction eu   # → database_id
pnpm exec wrangler kv namespace create INTEL --env staging      # → id
pnpm exec wrangler kv namespace create SALTS --env staging      # → id
```

Put the ids in place of the `REPLACE_WITH_*` values in `apps/{api,ingest,jobs}/wrangler.jsonc`. Create two Pages projects per environment: `sitewarden-dashboard-staging` (app.staging.<domain>) and `sitewarden-site-staging` (staging.<domain>). Add custom domains, then routes for the Workers: `app.<domain>/api/*` → sitewarden-api, `in.<domain>/*` → sitewarden-ingest.

## 2. Secrets (per Worker, per environment)

```sh
# apps/api
wrangler secret put BETTER_AUTH_SECRET --env staging     # 32+ random characters
wrangler secret put ENCRYPTION_KEY --env staging         # same value in api, ingest and jobs
wrangler secret put TURNSTILE_SECRET_KEY --env staging
wrangler secret put RESEND_API_KEY --env staging
wrangler secret put GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET / GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET
wrangler secret put CF_ACCOUNT_ID / CF_API_TOKEN         # read-only Analytics token
wrangler secret put OPERATOR_EMAILS --env staging        # who sees /admin/usage
wrangler secret put TELEGRAM_BOT_TOKEN --env staging     # optional
# apps/ingest: ENCRYPTION_KEY, RESEND_API_KEY, TELEGRAM_BOT_TOKEN (optional)
# apps/jobs:   ENCRYPTION_KEY, RESEND_API_KEY, OWNER_EMAIL, CF_ACCOUNT_ID, CF_API_TOKEN, TELEGRAM_BOT_TOKEN
```

## 3. GitHub

Create environments `staging` and `production` with secrets `CLOUDFLARE_API_TOKEN` (Workers, D1, Pages edit) and `CLOUDFLARE_ACCOUNT_ID`, and variables `APP_ORIGIN`, `SITE_URL`, `INGEST_URL` (`https://in.<domain>/v1/collect`), `TURNSTILE_SITE_KEY`, `SECURITY_EMAIL`, `PRIVACY_EMAIL` and, for production, `INDEXNOW_KEY`. Add yourself as a required reviewer on `production`, so a tag waits for your approval. Then set the repository variable `DEPLOY_ENABLED=true`.

## 4. After the first deploy

- Check the usage page (`/admin/usage`) shows figures: the GraphQL field names follow Cloudflare's public schema (ADR 0012).
- Submit `https://<domain>/sitemap-index.xml` to Google Search Console and Bing Webmaster Tools.
- Run the staging detection validation (`docs/detection-validation.md`) and the manual pentest (`SECURITY-REVIEW.md`).
- Load-test ingest on staging with k6 (free, open source): `/v1/collect` p95 should stay under 50 ms (SPEC §15, M2).
- Turn on D1 Time Travel and schedule the weekly encrypted export (SPEC §12).
