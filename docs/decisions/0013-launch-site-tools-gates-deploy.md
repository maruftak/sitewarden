# 0013 — Marketing site, free tools, CI security gates and deployment

- Status: accepted (2026-10-05). Milestone M6.

## Decisions

1. **The marketing site is static Astro on its own Pages project** (`apps/site`), separate from the dashboard, so it can't reach the app's cookies or API by accident. Every page is HTML with no client framework. The only script is the free-tool form, bundled as a file (`assetsInlineLimit: 0`), so the CSP needs no `'unsafe-inline'`. The CSP and the other security headers are written into `_headers` after the build (`scripts/postbuild.ts`), with `connect-src` set to the app origin.
2. **Content lives in typed data files** (`src/data/site.ts`) that drive the feature, integration, use-case, comparison, tool, learn, guide, docs and blog templates. Tests keep titles under 60 characters and descriptions between 50 and 155, and keep paths and titles unique. Each page carries a canonical URL, Open Graph and Twitter tags, and one JSON-LD graph (Organization, WebSite, BreadcrumbList and the page's own type). The build writes the sitemap, `robots.txt`, `security.txt` (expiring 180 days after the build) and an Open Graph image for every page, rendered with satori and resvg from the bundled IBM Plex fonts, so no image service is needed. Production deploys ping IndexNow.
3. **Legal pages ship as drafts** behind a visible banner until a solicitor has reviewed them (privacy, terms, DPA, acceptable use, cookies, subprocessors). The privacy page includes a paragraph customers can paste into their own policy.
4. **Free tools only do what a browser does** (SPEC §13): security headers, the certificate from Certificate Transparency logs, SPF/DMARC/DKIM from public DNS, AI-crawler rules in robots.txt, and a user-agent lookup. They run on the API Worker at `/api/tools/*` and share checks with the weekly scan through `@soc/scanner`. Tools that fetch need Turnstile; every tool allows 30 calls an hour per address; outbound requests go through the SSRF guard. The marketing origin (`SITE_ORIGIN`) is the only cross-origin caller allowed, and only for these routes, which use no cookies. Results are rendered with `textContent`.
5. **Security gates in CI, all free:**
   - **Semgrep** with the OWASP Top Ten, TypeScript, JavaScript and secrets rulesets. The container is pinned by digest, and any finding fails the job.
   - **OWASP ZAP baseline** (2.17.0) against both built sites, served by `wrangler pages dev` so the real `_headers` apply. A missing CSP, anti-framing or nosniff header fails the job; the other rules warn or are ignored with reasons in `.github/zap-rules.tsv`.
   - **Lighthouse CI** on nine templates, failing below 95 in any category.
   - The existing gitleaks and `pnpm audit` jobs.
6. **Supply chain:**
   - pnpm refuses releases younger than a day (`minimumReleaseAge`), exotic sub-dependencies, and packages whose trust level dropped since the last release (`trustPolicy: no-downgrade`, with three named exceptions for older releases already in the lockfile).
   - The age goes to a week (10080 minutes) on 2026-10-12, once the lockfile's newest packages are that old.
7. **Deployment is one workflow, off by default.**
   - CI calls `deploy.yml`, a reusable workflow, for staging once every job has passed on a push to `main`; a `v*` tag deploys production. There is no `workflow_run` trigger, so a fork's pull request can never run its code with the deploy secrets. Semgrep caught that in the first version.
   - Nothing runs until the owner sets `DEPLOY_ENABLED=true`.
   - Each run applies D1 migrations, deploys the three Workers, builds and deploys both Pages projects, then pings IndexNow on production.
   - Wrangler `env.staging` and `env.production` blocks hold separate D1 databases, KV namespaces and Analytics Engine datasets, with placeholder ids until the account exists. Secrets are set with `wrangler secret put` and never committed.
   - GitHub environments hold the Cloudflare token, so production can require approval. `docs/deploy.md` lists every resource, secret and post-deploy check.
8. **Certificates come from crt.sh, then Cert Spotter** (free, no key) when crt.sh fails, which it often does: trying the owner's two sites found it returning 502 for both. If neither answers, the free tool says the logs are unavailable (503) and the expiry job keeps the stored date, so an outage never reads as "no certificate". The fallback adds a subrequest only when crt.sh fails.

## Deviations

- The pentest (SPEC §16) and the k6 latency check from M2 need staging; both are owner items in `SECURITY-REVIEW.md` and `docs/deploy.md`.
- No COEP header: `require-corp` would break the Turnstile frame. The other three ZAP warnings are accepted in `SECURITY-REVIEW.md` section 4.
- The site's default domain is a placeholder (`SITE_URL`, `PUBLIC_APP_ORIGIN`) until the owner picks a product name and domain.
