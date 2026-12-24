# PROGRESS

Agent-maintained milestone log. See SPEC.md Section 17.

## Status

| Milestone                   | State                                          | Notes              |
| --------------------------- | ---------------------------------------------- | ------------------ |
| Setup                       | Done (2026-10-03)                              | Repo, SPEC.md, git |
| M0 Foundations              | Done (2026-10-03)                              | See below          |
| M1 Accounts, orgs and sites | Done (2026-10-03)                              | See below          |
| MVP Step 0: M1 hardening    | Done, awaiting review (2026-10-03)             | See below          |
| MVP Step 1: ingest core     | Done, awaiting review (2026-10-04)             | See below          |
| MVP Step 2: M2 complete     | Done (2026-10-04)                              | See below          |
| M3 Detection and incidents  | Done (2026-10-04)                              | See below          |
| M4 Alerts and response      | Done (2026-10-05)                              | See below          |
| M5 Uptime, scans, reports   | Done (2026-10-05)                              | See below          |
| M6 Launch                   | Done (2026-10-05); launch waits on owner items | See below          |
| Ready for users             | In progress (2026-12-24)                       | See below          |

## Ready for users (2026-12-24)

Work on the `ready-for-users` branch (PR open), making the project something real people and contributors can pick up. Not merged; `main` and deploys untouched.

- **One-code connection for every connector.** A site connects with a single connection code and an ownership check the connectors answer themselves (no DNS editing): WordPress plugin (PHP), Cloudflare Worker, Node package (`sitewarden`: Express/Fastify/Next.js), server-log agent (Python). One signed event format, shared test vectors across all three languages. Dashboard Connect page walks through each.
- **Detection accuracy.** Incidents count each attempt once and keep counting after a rule fires; a login that worked after failures is read from traffic on any site (not just `wp-login.php`), but only after a genuine wrong-password answer; visitors and page views are counted for sites without the snippet, never double-counted with it. The geo login rules (new country, impossible travel) now work on every connector: ingest fills in country and ASN for login events that arrive without one, from Team Cymru over DoH, cached and budgeted.
- **Protection reaches Node sites.** Blocking a source (403) was enforced on Cloudflare and WordPress; the Node package now does it too, opt-in (`block: true`), fetched signed, refreshed in the background, allow entries winning, fail-open. The log agent still only observes.
- **Robustness.** The block/allow list refuses duplicate entries (a 500-cap security control); a committed regression test proves a content site's ordinary day — asset-heavy pages, a verified Googlebot, 404s, sitemap and feed, a login — raises no false alarms.
- **Project files.** README, AGPL-3.0 licence (connectors MIT/GPL), CONTRIBUTING, SECURITY, and a self-hosting guide (`docs/deploy.md`). ADR 0015 records the connector architecture. `pnpm demo` runs the whole product locally with a sample attacked site.
- **CI.** New `connectors` job runs the Node, Worker, PHP (158) and Python (30) connector tests and a build-sync check — none ran before.
- **Dependencies.** `pnpm audit --audit-level high` was failing (pre-existing); patched the vulnerable transitive deps via overrides, with two documented, non-applicable advisories triaged in `auditConfig`.
- **Claims corrected.** Rule-count copy made durable; connection instructions fixed to match the shipped connectors (package name, single code, WordPress plugin ships).
- **Validated locally** (CI can't run until the account's GitHub Actions billing is cleared, or the repo is public — the runs fail before any step with a billing/spending-limit notice): ~1,340 unit and integration tests across 12 packages with coverage gates met, plus scripts, the connectors' TypeScript/PHP/Python tests and build-sync check, typecheck, lint, format, the three site builds, the free-tier budget, `pnpm audit --audit-level high`, and `astro check` — all green. Attack detection and false-alarm rate checked end to end against a local copy of a real site (646 ordinary requests → zero false alarms; scanner/SQLi/brute-force → correct incidents). The CI jobs that need their own tooling or network (Semgrep, ZAP, Lighthouse, gitleaks) can't run here, but the changes don't bear on them.

See the gap analysis in `docs/gap-analysis.md` for what's still open.

## Working values

- `{{PRODUCT_NAME}}`: not chosen. Codename `soc-platform`, package scope `@soc/*`, Worker names `soc-*`.
- `{{DOMAIN}}`: not chosen. Beta on `*.pages.dev`.
- `{{OWNER_EMAIL}}`: not set.

## M0 Foundations — done

- pnpm 11 + Turborepo monorepo, TypeScript 5.9 strict (`noUncheckedIndexedAccess`), ESLint 10 flat config, Prettier, Husky pre-commit.
- `packages/shared`: UUIDv7 ids, roles/severities/statuses, free-tier limits and quotas, IDN domain normalisation (Punycode), shared security headers.
- `packages/db`: Drizzle schema for every SPEC §7 table except Better Auth's own (M1), migration `0000_init.sql`, scoped data layer (`createDb`, `forOrg`, `forSite`).
- Tenant isolation suite: 85 tests across 12 tenant tables × select/count/update/delete/insert-smuggle, plus site-scope, OR-escape and id-validation guards.
- ESLint security bans, each proven by a test: raw D1 outside `packages/db`; `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML` and `document.write` everywhere.
- `apps/api` (`/api/health`), `apps/ingest`, `apps/jobs` (cron dispatcher, no jobs yet): Hono Workers with SPEC §12 headers and `noindex`, tested in the Workers runtime.
- `pnpm budget`: free-tier simulation. Planned design under 60% on every metric; the spec taken literally is over. See ADR 0004.
- CI (`.github/workflows/ci.yml`): format, lint, typecheck, test, budget, `pnpm audit --audit-level high`, gitleaks. Actions pinned by SHA.
- ADRs 0001–0004 in `docs/decisions/`.

### Suite results (local, 2026-10-03)

| Suite                          | Result                                               |
| ------------------------------ | ---------------------------------------------------- |
| shared                         | 26 passed                                            |
| db (incl. isolation)           | 85 passed                                            |
| api / ingest / jobs            | 4 + 4 + 4 passed                                     |
| scripts (budget, ESLint rules) | 15 passed                                            |
| lint, typecheck, format        | clean                                                |
| pnpm audit (high)              | clean after overrides (1 moderate remains, dev only) |

### Deviations

- `uptime_state` has `org_id` (ADR 0002).
- Ingest design changes needed for the free tier (ADR 0004).
- Section 15 roadmap drafted by agent (ADR 0003).
- Pinned slightly older eslint (10.11.0) and workers-types (5.20260930.2) to respect pnpm's minimum release-age supply-chain gate instead of bypassing it.
- `pnpm-workspace.yaml` overrides undici (≥7.29.1) and sharp (≥0.35.4) inside Miniflare (dev only) to clear high advisories.

### Known issues

- SQLite text "enums" are not enforced by CHECK constraints; Zod validation at every boundary covers this. Revisit if raw writes ever appear.
- `wrangler.jsonc` D1 `database_id` is a placeholder; create real databases (EU jurisdiction, SPEC §12) before the first staging deploy.
- No remote GitHub repo yet; CI has not run on GitHub.

## M1 Accounts, orgs and sites — done

- **Auth** (`apps/api/src/auth.ts`, ADR 0005): Better Auth 1.7.7 on D1 through the `packages/db` adapter. Magic link (hashed tokens, 10 min), Google/GitHub OAuth when keys are set, passkeys, TOTP with backup codes. Turnstile guards magic-link send.
- **Step-up MFA**: Better Auth's 2FA only challenges password logins, so our own gate makes magic-link and OAuth sessions prove TOTP or a passkey. Owners and admins must enrol a factor. Disabling 2FA needs a factor in the last 15 minutes.
- **Sessions**: `__Host-sa.session_token` via a cookie shim that also drops tossed `__Secure-` cookies. 7-day idle and 30-day absolute limits. Origin check plus per-session CSRF token.
- **Rate limits**: in-memory Durable Object limiter (zero storage writes) on magic links (per IP and per email), verification, 2FA, passkeys, org creation and site checks.
- **Orgs and roles**: own model through the scoped layer. Non-members get 404 so org ids can't be probed. Owner-only audit log.
- **Sites**: IDN to Punycode, `pk_live_`/`sk_live_` keys (secret SHA-256 at rest, shown once), rotation, deletion of all site data, 50 sites per org.
- **`packages/net`**: SSRF-safe fetch (DoH pre-resolution, private/metadata/NAT64/6to4 ranges blocked, same-host redirects only, timeout, size cap), DoH client, DNS/meta/file verification using `HTMLRewriter`.
- **Jobs**: hourly cron re-verifies sites weekly, 8 per run to stay inside the free 50-subrequest and 50-query caps. Verification is withdrawn after 2 consecutive failures, with an audit entry.
- **Dashboard** (`apps/dashboard`): React 19, Vite 8, TanStack Router and Query, Tailwind 4, IBM Plex. Pages: sign-in, step-up, 2FA/passkey setup, create workspace, sites list, add-site wizard (secret shown once), verification tabs, site detail (rotate, delete), audit log. Simple/Expert toggle, light/dark/auto themes, teaching empty states, glossary terms. 137 KB JS gzipped (budget 300 KB). Static CSP on Pages: `'self'` plus Turnstile only, no inline scripts.

### Suite results (local, 2026-10-03)

| Suite                                                    | Result                                                                         |
| -------------------------------------------------------- | ------------------------------------------------------------------------------ |
| shared / net / db                                        | 26 / 68 / 90 passed                                                            |
| api (auth, orgs, sites, roles, route-registry isolation) | 50 passed                                                                      |
| jobs / ingest / dashboard unit                           | 9 / 5 / 9 passed                                                               |
| scripts (budget, ESLint rules)                           | 15 passed                                                                      |
| E2E Playwright: Chromium, Firefox, WebKit, Pixel 7       | 12 passed, axe clean (light and dark)                                          |
| Coverage, lines                                          | api 91%, net 97%, dashboard lib 85%, jobs 83%, shared 81%, db 80%, ingest 100% |
| lint, typecheck, format                                  | clean                                                                          |

### Deviations

- Own org model instead of Better Auth's organisation plugin (ADR 0005).
- Cookie shim for `__Host-` (ADR 0005).
- Hand-built UI primitives in `apps/dashboard/src/ui` instead of shadcn/ui: about 8 small components, nothing to vendor. Move to `packages/ui` when the marketing site needs them (M6).
- Dashboard pages are covered by Playwright, not unit tests; the unit coverage gate measures `src/lib` only.
- Tests may read D1 directly (ESLint override for `test/**`); production code may not.
- Workspace override `vite: 8.3.1` removes duplicate Vitest copies, which broke coverage.

### Known issues

- **Coverage gate is 80% lines per package; SPEC asks for 90% (95% in detections).** Gaps: db 80%, shared 81%, jobs 83%. Raise the thresholds as M2/M3 add tests.
- New-device login email and member invitations deferred to M4.
- ~~Passkey flows are wired but not E2E-tested.~~ Done in Step 0.
- Rate-limit windows reset when an idle limiter Durable Object is evicted. This is acceptable for abuse control, since an active attacker keeps it warm.

## MVP Step 0: M1 hardening — done, awaiting review

- **Security fix (found during this step): MFA bypass in M1.** Better Auth's `get-totp-uri` gave the TOTP secret to an MFA-pending session, and pending sessions could enrol a new factor and be marked verified. Now: those endpoints are blocked, and pending sessions may only call an allowlist (finish step-up, read session, sign out, sign in). Regression tests added. ADR 0007.
- **Passkey-first sign-in:** passkey button first, browser autofill on the email field (conditional mediation), then Google/GitHub, then the email link. One-time, skippable "Add a passkey so you don't need email next time" page after any sign-in without a passkey (once per session, stored on the session row).
- **Google and GitHub OAuth:** buttons driven by `GET /api/session/providers`; linking by email only when the provider says it is verified; unverified provider emails can't create, link or sign in (pre-hijack defence); OAuth sessions go through the existing step-up gate; errors shown in plain English on `/login`.
- **Own backup codes:** 10 × 50-bit Crockford codes, HMAC-SHA-256 (server-secret pepper, user-bound) at rest in `backup_codes`, set replaced on regeneration, issued with the first factor and after recovery. Better Auth's codes are off. Recovery: "Lost your phone? Use a backup code" → session MFA-verified → audit entry in every workspace → email to every other owner (or the user when sole owner) → "Set up a new second step" (passkey or new authenticator) → fresh codes.
- **Coverage gates raised to 90%** (lines, statements, functions) for `apps/api`, `packages/net`, `apps/jobs`; branches 85% (api) and 90% (net, jobs).
- **ADR 0006:** weekly re-check ceiling (8/hour ≈ 1,344 sites/week) and the scale path. **ADR 0007:** auth hardening.
- Migration `0002_hardening_backup_codes.sql`: `backup_codes` table, `sessions.passkey_prompt_at`.

### Suite results (local, 2026-10-03)

| Suite                                                | Result                                                                            |
| ---------------------------------------------------- | --------------------------------------------------------------------------------- |
| api (auth, OAuth, account, session, config, cookies) | 117 passed                                                                        |
| net / jobs / db / shared / dashboard unit            | 100 / 15 / 96 / 26 / 25 passed                                                    |
| scripts (budget, ESLint rules)                       | 15 passed                                                                         |
| E2E Playwright: Chromium, Firefox, WebKit, Pixel 7   | 33 passed, 11 skipped (passkey runs on desktop Chromium only; screenshots opt-in) |
| Coverage, lines / branches                           | api 99% / 87%, net 99% / 92%, jobs 100% / 100%, dashboard lib 89%                 |
| lint, typecheck, format, build, budget, audit high   | clean (dashboard 139 KB JS gzipped)                                               |

### Deviations

- Backup codes are hashed with HMAC-SHA-256 keyed by `BETTER_AUTH_SECRET` (a pepper) rather than plain SHA-256, at the owner's request after review. Rotating that secret invalidates backup codes.
- The passkey prompt shows once per session (every sign-in without a passkey, including users who already have a passkey on another device), not once per account.
- Three existing API assertions changed from `toEqual` to `toMatchObject` because `/api/session` gained fields (`mfa.totp`, `mfa.passkeys`, `mfa.backupCodesLeft`, `passkeyPrompt`). The onboarding E2E now skips the new passkey prompt. Same behaviour checked otherwise.
- `VITE_OAUTH_PROVIDERS` removed; the API is the single source of which providers exist.
- New E2E specs use their own `CF-Connecting-IP` (documentation range) so per-IP auth limits don't couple specs. Cloudflare overwrites this header when deployed.
- IPv6 parser in `packages/net` now rejects `::` that stands for zero groups (e.g. `1:2:3:4:5:6:7:8::`); found by the new tests.

### Known issues

- ~~Plain SHA-256 backup codes~~ and ~~resolver outages counted as re-verify failures~~: both fixed after review (Step 0 follow-up). Resolver outages are now deferred and retried in about 6 hours (ADR 0006).
- In Playwright's Linux WebKit (no `navigator.credentials`) the passkey prompt never shows; E2E asserts that.
- `packages/db` (83%) and `packages/shared` (81%) still use the 80% gate; Step 0 scope was auth, session, MFA, CSRF, cookies, net and the re-check job.
- OAuth is tested against faked provider responses only. Real Google/GitHub apps (client ids, callback URLs) still need creating before staging.

## Open issues for the owner

1. **A test site on Vercel** (behind an edge/Node connector): if its DNS record is "DNS only", the edge connector needs it proxied through Cloudflare. Decide before Gate A: proxy it, or use the Node connector and document.
2. **10 ms CPU** per request for HMAC + Zod + decoding on 100-event batches: benchmark in M2.
3. **Global write-budget guard** must be a Durable Object counter, not KV (1,000 KV writes/day).

## MVP Step 1: ingest core (first part of M2) — done, awaiting review

Scope was written by the agent at the owner's request ("u do it") and approved ("go").

- **`POST /v1/collect`** (browser snippet): public key + Origin/Referer must match the site's verified domain or `www.` twin; 2 KB cap; unverified/unknown keys 401; CORS preflight; one Analytics Engine point per page view.
- **`POST /v1/events`** (SDKs): `X-Site-Key` + HMAC-SHA256 signature over `timestamp.body`, 5-minute window, per-location replay guard, 256 KB / 100 events, one point per event.
- **Enrichment:** country and ASN from `request.cf`, hosting-ASN flag, device class, daily-salted visitor hash (salt in KV, expires after 48 h).
- **Bot classification:** new `packages/detections` (human, claimed search engine, AI crawler, SEO tool, monitoring, scanner, automation).
- **Rate limits:** Workers Rate Limiting binding (30/10 s per IP, 600/min per key) with an in-isolate fallback.
- **`packages/shared`:** Zod wire schemas (unknown fields stripped, strings truncated, no body/cookie/header fields) and query redaction.
- **`packages/snippet`:** cookieless, storage-free, SPA-aware, never throws; **586 B gzipped**; size checked in tests and CI.
- **CPU:** full 100-event batch **0.68 ms** median (`scripts/ingest-cpu.test.ts`).
- ADR 0008.

### Suite results (local, 2026-10-04)

| Suite                         | Result                              |
| ----------------------------- | ----------------------------------- |
| ingest                        | 42 passed; lines 99%, branches 94%  |
| detections                    | 31 passed; lines 100%, branches 97% |
| snippet                       | 8 passed; 586 B gzipped             |
| shared / db                   | 41 / 97 passed                      |
| scripts (budget, ESLint, CPU) | 16 passed                           |
| api / net / jobs / dashboard  | unchanged, passing                  |
| lint, typecheck, format       | clean                               |

### Deviations

- Signing key is `SHA-256(sk)` (the stored hash), because the raw secret is never stored (ADR 0008 §1).
- Replay protection is per Cloudflare location until the M3 per-site Durable Object (ADR 0008 §2).
- Server auth/admin events are counted in Analytics Engine only; D1 security events arrive with M3.
- The snippet's default endpoint is set at build time (`INGEST_URL`), since `{{DOMAIN}}` is not chosen; `data-endpoint` overrides it.

### Known issues

- Workers Rate Limiting binding: Free-plan availability not confirmed in the docs. Check on the first staging deploy (ADR 0008 §4).
- `s.js` is built but not yet hosted; Pages hosting comes with the dashboard pages in Step 2.
- KV namespace and Analytics Engine dataset ids are placeholders, like the D1 id.
- No E2E for ingest yet: Step 2's "waiting for first event" screen is the natural E2E.

## MVP Step 2: rest of M2 — done

Owner asked to "just complete the application" (2026-10-04): milestones now run back to back, each on a branch merged only when CI is green.

- **Dashboard:** site sections (Overview, Live, Visitors, Bots, Connect, Settings); waiting-for-first-event screen that turns into numbers on its own; SVG charts with validated colours, hover/keyboard read-out and table view; robots.txt generator for AI crawlers; Connect wizard with an honest coverage table.
- **API:** traffic overview, breakdowns, live feed and status per site, behind one `TrafficStore` (Analytics Engine in production, D1 mirror locally). Route-registry isolation tests cover the new routes automatically.
- **Ingest:** shared traffic layout, search-engine verification by reverse+forward DNS, edge connector relays and pre-aggregated counts, local D1 mirror (refused when deployed).
- **Snippet:** built into the dashboard's static assets at `/s/v1.js` with a published SRI hash.
- **`packages/sdk-node`:** Express, Fastify, Next.js; contract-tested against ingest.
- **`packages/edge-connector`:** fail-open Worker + Durable Object buffer for customers' accounts.
- **E2E:** the real snippet from the Connect page, loaded on a simulated customer page, brings the first visit into the dashboard (all four browsers).
- ADR 0009.

### Deviations

- No world map yet (ranked countries with names and flags).
- SDK events have country only when the customer's site is behind Cloudflare (`CF-IPCountry`); no IP database (D1 write limits).
- Onboarding E2E now checks the Expert details on the Settings tab (the site page became sections).
- "Deploy to Cloudflare" button waits for a public repository; manual steps shown meanwhile.

## M3 Detection and incidents — done

- **Engine (`packages/detections`):** decoding pipeline, all v1.0 rules (31: signature, threshold, sequence, anomaly), incident scoring, generated titles and summaries, allow/block-list matching. 255 tests; every signature rule has positive and negative fixtures; lines 99%.
- **Site monitor (ingest Durable Object):** one call per signed batch; allowlist suppression, per-site rule overrides, sliding windows, incident correlation, buffered D1 writes at most once a minute; per-site quota with sampling; global write-budget guard; IP reputation across sites without site identity.
- **Storage:** `security_events` rebuilt `WITHOUT ROWID` (1 written row per insert and per delete instead of 3); `incidents.snapshot` so open incidents survive restarts.
- **API:** org queue by risk, per-site incidents and detail, acknowledge/resolve, "not an attack" with optional allowlisting, attacker profile, logins report, allow/block lists, rule tuning. All covered by the route-registry isolation tests.
- **Dashboard:** Incidents (org and site), incident detail (what happened, did it work, what to do, techniques in kill-chain order, raw events in Expert), attacker profile, Logins, Protection (lists and rules), "All good / N things need attention" on the overview, incident counts on the sites list.
- **E2E:** an attack sent with our own Node SDK becomes incidents in the dashboard; XSS in the user agent renders as inert text in Expert raw events.
- **Budget:** model updated (no beacons on Durable Objects, retention deletes counted): D1 36%, DO 33.6%, all under 60%.
- ADR 0010.

### Deviations

- Detections branch coverage gate 80% (lines/statements/functions 95%).
- AUTH-007 flags any login from Tor or hosting networks (account roles aren't known).
- RATE-002 only for server-connected sites until M5 rollups.

## M4 Alerts and response — done

- **Alerts:** ingest sends them from the site monitor (email, Telegram, Slack, Discord, signed webhooks) with per-channel severity, daily digest for medium, quiet hours with time zone and an hourly cap; one alert per incident plus one escalation; high and critical within seconds.
- **Channels:** add, confirm with a 6-digit code, resend, test, edit routing, pause, remove; settings sealed per row; webhook secret shown once. Dashboard: Settings → Alerts.
- **Response:** block an attacker from the incident (24 h, 7 days or until removed) with Undo; opt-in auto-block per rule; edge connector block mode (403, allow wins, fails open); copy-paste rules for Cloudflare, Nginx, Apache, ufw and iptables; IOC export (CSV/JSON); AI notes labelled as AI-written (deployed only); block lists refuse your own network.
- **Team:** members, roles, removal and leaving, invitations by email with a sign-in round trip, last-owner protection. Dashboard: Settings → Team and `/invite/:token`.
- **Notices:** email on sign-in from a new browser and system.
- **Resilience:** D1 writes that never ran are retried; a failed monitor flush finishes from an alarm without double alerts (found by a lost incident in main's E2E run). Turning a rule on or off no longer wipes its tuned thresholds.
- **E2E:** an SDK-sent attack emails the owner exactly once within a minute, then the owner blocks and unblocks the attacker; an invited teammate joins from the email link.
- ADR 0011.

### Deviations

- Digest, weekly report and budget emails are sent by the M5 jobs Worker; M4 queues digest rows.
- Telegram needs the operator's bot token (owner item); the option is hidden without it.
- Copy-paste rules cover ufw and iptables instead of fail2ban (fail2ban needs a jail name we can't know).

## M5 Uptime, scans, reports and operations — done

- **Jobs Worker:** four bounded triggers (ADR 0012). Uptime every 5 minutes for every verified site through the SSRF guard, re-checked before "down", state and downtime log on change only, down/back-up messages to channels. Certificate expiry from Certificate Transparency logs, warned once inside 14 days. Weekly security scan plus "scan now". Hourly rollups for every site in one set of queries. Retention by slices (14 days events, 90 days incidents, 13 months history), deleted-workspace purges, daily digests, Monday reports, Tor exit list, operator budget and usage warnings at 70% and 90%.
- **API:** uptime (state, availability, changes, response times where kept), scans (findings, grade, history, scan now), reports (any range up to 13 months, CSV), workspace settings, export without secrets and deletion, account export and deletion, operator usage page. All covered by the route-registry isolation tests.
- **Dashboard:** Uptime and Scan sections per site, Reports (with print and CSV), Settings → Workspace, Account, operator usage page.
- **E2E:** health pages teach until data arrives, scan now is queued, an owner exports and deletes the workspace and then the account.
- **Budget:** cron load and KV writes added; planned design stays under 60% everywhere (AE 56.5%, Workers 48.5%, D1 36%, DO 33.6%, KV 15%).
- **Fixes found on the way:** the Node SDK queued login events out of order (a login that worked could arrive before the failures); the site monitor now processes batches in time order; an incident that first looks like it worked gets its one escalation even at the same severity.
- ADR 0012; `docs/detection-validation.md`.

### Deviations

- Detection validation on staging copies waits for the owner's account and sites (Gate A); local evidence is 30 of 30.
- Bot list refresh is the Tor exit list only; crawlers are verified by DNS (ADR 0009).
- Local runs keep no response-time history (Analytics Engine only).

## M6 Launch — done; launch waits on owner items

- **Marketing site** (`apps/site`, ADR 0013): static Astro on its own Pages project, 50 pages from typed data files: home, 5 features, 9 integrations, 4 use cases, 2 comparisons, 5 free tools, learn and glossary, guides, docs, blog, pricing, security, disclosure, about, status, 404, and six legal drafts. Canonicals, JSON-LD, sitemap, robots.txt, security.txt, Open Graph images rendered at build time, IndexNow on production deploys. Strict CSP without inline scripts.
- **Free tools API** (`/api/tools/*`): security headers, certificate, email security, AI-crawler rules, user-agent lookup. Turnstile, 30 an hour per address, the SSRF guard, CORS for the marketing origin only. Checks shared with the weekly scan through the new `@soc/scanner` package.
- **CI gates:** Semgrep, ZAP baseline on both sites and Lighthouse CI, on top of gitleaks and `pnpm audit`. pnpm refuses brand-new releases, exotic sub-dependencies and trust downgrades.
- **Deploy:** staging and production Wrangler environments, `deploy.yml` (staging after green CI on main, production on `v*` tags, off until `DEPLOY_ENABLED`), `docs/deploy.md`.
- **Security review:** `SECURITY-REVIEW.md`: ASVS L2 by chapter with evidence, fixes made during the build, accepted risks, and the pentest checklist. Fixed on the way: the API's last-resort error handler logged part of each error message, which can quote request data; it now logs the error name only.
- **E2E:** home page (heading, canonical, JSON-LD, axe), the user-agent tool against the local API, the draft banner on legal pages, the 404 page.
- **Tried against real sites** (2026-10-05, the free tools through a local API with real DNS): the header, certificate, email-security and AI-crawler tools were run end to end and returned sensible grades and findings. (Specific results for particular sites are kept out of this repo.) One bug surfaced: crt.sh answered 502 and the certificate tool wrongly said "no certificate"; it now falls back to Cert Spotter (ADR 0013).
- **Caught by the new gates:** Semgrep flagged the deploy workflow's `workflow_run` trigger (a fork could have run code with the deploy secrets); CI now calls the deploy as a reusable workflow. ZAP showed that two Wrangler servers started together race for ports; CI now starts them one at a time.

### Suite results (local, 2026-10-05)

- Unit and integration: 1,132 tests in 14 packages, every coverage gate met.
- Format, lint and typecheck clean (`astro check`: 0 errors).
- Semgrep: no findings in code. ZAP baseline (marketing site): 0 failures, 62 rules passed, 4 accepted warnings. Lighthouse: 100 in all four categories on nine templates.
- E2E: 61 passed across the four browser projects; 11 skipped by design (visual captures run only with `SCREENS=1`, and the passkey test needs Chromium's virtual authenticator).

### Deviations

- Legal pages are drafts behind a banner until a solicitor reviews them.
- The pentest, the staging detection validation and the k6 latency check need staging (owner items).
- The product is named **SiteWarden** throughout (`packages/shared/src/brand.ts`); the domain is still a placeholder until the owner picks one.

### Owner items before launch

1. **Name and domain:** choose the product name and domain; replace the placeholders in `apps/site/src/data/site.ts`, `SITE_URL` and `PUBLIC_APP_ORIGIN`.
2. **Cloudflare:** create the account and resources per `docs/deploy.md` (D1 in the EU jurisdiction, KV, Analytics Engine, Pages projects, routes); replace the `REPLACE_WITH_*` ids; set the Worker secrets; create the GitHub environments; then set `DEPLOY_ENABLED=true`.
3. **Third-party accounts:** Google and GitHub OAuth apps, Resend with the domain verified, a Telegram bot, Turnstile keys.
4. **Legal:** solicitor review of the six legal pages, and ICO registration (data protection fee).
5. **Gate A:** connect the staging copies of the test sites, run `docs/detection-validation.md` (25 rules or more), then two weeks of real traffic.
6. **Security and load:** the manual pentest (`SECURITY-REVIEW.md` §6) and the k6 check on staging.
7. **First deploy:** confirm the GraphQL usage field names, turn on D1 Time Travel with a weekly encrypted export, and submit the sitemap to Google and Bing.
8. **2026-10-12:** raise `minimumReleaseAge` to 10080 in `pnpm-workspace.yaml`.

## M2 acceptance check

- Snippet, edge connector and Node SDK each deliver events locally: snippet in E2E, connector and SDK in contract/integration tests against the real signature check and schema. Staging delivery waits for a Cloudflare account.
- Ingest CPU: 0.68 ms for a full batch. Snippet: 1.0 KB raw, ~0.6 KB gzipped, checked in CI.
- k6 p95 < 50 ms locally: not run (k6 isn't installed here); the Workers handlers do no blocking work. Moved to the staging checks in `docs/deploy.md` (M6).

Ingest Worker (`/v1/collect`, `/v1/events`), key auth, HMAC and replay checks, enrichment, bot classification, Analytics Engine; browser snippet served from Pages; edge connector with customer-side Durable Object buffering (ADR 0004); Node SDK; dashboard overview, Live, Visitors and Bots. Plan will be posted before code.
