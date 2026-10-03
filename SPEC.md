# SOC Platform — Master Build Prompt & Specification

Oct 3, 2026 · @Md Al Maruf Mia

## 1. How to use this document

This whole document is the prompt. Save it in the root of an empty repository as SPEC.md, then start your AI coding agent (Claude Code recommended) with the kickoff prompt below. The agent builds the platform one milestone at a time and stops for your review after each one.

Placeholders to replace before you start:

- `{{PRODUCT_NAME}}` — the brand name (check it is free as a .com and has no UK trademark clash on the IPO register).
- `{{DOMAIN}}` — the marketing domain, e.g. example.com. The dashboard lives at app.`{{DOMAIN}}`, the ingest API at in.`{{DOMAIN}}`.
- `{{OWNER_EMAIL}}` — your admin and security contact address.

### Kickoff prompt (paste into the agent)

> You are a senior full-stack engineer and security architect. Read SPEC.md in full before writing any code.
> Build {{PRODUCT_NAME}} exactly as specified, milestone by milestone (Section 15), following the working
> rules in Section 17. Before each milestone: restate its scope, list the files you will create, and flag any
> conflict with the zero-cost constraint (Section 3). After each milestone: run all tests, update
> PROGRESS.md and STOP for my review. Never add a paid service, never weaken tenant isolation, and never
> skip a security control to save time. If something in SPEC.md is ambiguous, ask me instead of guessing.
> Start with Milestone 0.

### One honest note on "free"

The hosting, database, email, monitoring and AI features in this spec all run on free tiers at £0/month. Two things are not free: a custom domain (about £8–12/year; you already own letsgotürkiye.com, so you know the drill) and, once you collect customers' data as a business, the UK ICO data protection fee (tier 1, roughly £52/year). You can launch the beta on a free `*.pages.dev` subdomain, but Google ranks a real domain far better, so budget for one before the SEO push.

## 2. Product vision, goals and users

`{{PRODUCT_NAME}}` is a cloud SOC (Security Operations Centre) for small websites: anyone can connect a site in under 5 minutes and see who visits, which bots crawl it, and every attack attempt, explained in plain English. The gap it fills: Cloudflare, Sucuri and Wordfence protect sites but explain little, while SIEMs like Wazuh or Splunk are too complex for a shop owner.

### Goals for v1.0

1. **Connect any website** — a non-technical user connects a site in under 5 minutes, with no server access needed for the basic tier.
2. **See everything observable** — traffic, visitor geography, bots (good, bad and AI crawlers), login activity, and attack attempts grouped into incidents.
3. **Explain like a human analyst** — every alert answers: what happened, how serious, what the attacker tried, and the exact fix.
4. **Private by design** — strict tenant isolation, minimal data, UK GDPR compliant from day one.
5. **Rank on Google** — an SEO-first public site with free tools and content that bring organic signups.
6. **£0 running cost** — entirely on free tiers until revenue justifies paid plans.

### Target users

| User | What they want | How the product serves them |
|---|---|---|
| Small business owner (restaurant, shop, travel agency) | "Is my site OK? Is anyone attacking it?" | Simple mode: health score, plain-English alerts, one-click fixes |
| Freelance web developer or agency | Watch all client sites in one place | Multi-site overview, team access, weekly client reports |
| Developer or student | Deep visibility, raw data, learning | Expert mode: raw requests, payloads, MITRE ATT&CK and OWASP mapping, API |
| Security learner / CTF player | See real attack traffic on their own lab sites | Expert mode plus detection rule explanations |

### Success metrics (first 6 months after launch)

- Time to first event after signup: under 5 minutes for 80% of new sites.
- Detection quality: under 5% of alerts marked "false positive" by users.
- 100 connected sites, of which 30 active weekly.
- 1,000 monthly organic visitors from Google to the marketing site.

### Non-goals for v1.0

The product monitors and alerts; it does not host websites, run a full WAF or reverse proxy (Phase 3), do endpoint/antivirus monitoring, or scan sites the user has not verified they own.

## 3. Non-negotiable constraints

These rules override every other section. If a feature cannot meet them, the agent must say so and propose an alternative rather than quietly breaking one.

1. **Zero running cost.** Only free tiers, with no card-required trials that auto-convert. Every service must have a documented free-tier limit and a plan for what happens when it is hit (degrade gracefully, never bill).
2. **No commercial-use violations.** Free tiers that ban commercial use (e.g. Vercel Hobby) must not host anything that will later earn money.
3. **Tenant isolation is absolute.** No query, cache key, log line, export or AI prompt may ever mix data from two organisations. Every data access goes through one scoped data layer (Section 7).
4. **Privacy by design.** Collect the minimum. Never store passwords, form contents, card data, cookies or full request bodies from customer sites. The browser snippet is cookieless.
5. **Security first.** Target OWASP ASVS Level 2 for the platform itself. The platform is a high-value target because it holds security data for many sites.
6. **SEO first for the public site.** Every public page is statically generated or server-rendered HTML, fast (Core Web Vitals "Good"), and indexable. The logged-in dashboard is never indexed.
7. **Usable by non-technical people.** Every screen has a Simple mode. No jargon without a one-line explanation.
8. **Only scan what is verified.** Active checks (headers, TLS, exposed files, uptime) run only against domains the user has proven they own.
9. **Lightweight on customer sites.** The browser snippet is under 5 KB gzipped, loads async, and never slows the page or breaks it if the platform is down.
10. **Honest marketing.** The site never claims to see or block what it cannot. Coverage per connection method is stated clearly.

## 4. Free hosting architecture

The whole platform runs on Cloudflare's free developer platform, because it is the only provider that gives edge compute, a SQL database, analytics storage, cron jobs, AI, bot protection and free GeoIP on every request, at £0 and with commercial use allowed. Free limits reset daily at 00:00 UTC and, on the free plan, requests fail rather than bill when exceeded (Workers pricing, D1 pricing).

| Need | Service (free tier) | Key free limit | Used for |
|---|---|---|---|
| Marketing site, blog, docs | Cloudflare Pages | Unlimited static bandwidth | SEO site at `{{DOMAIN}}` |
| Dashboard app | Cloudflare Pages | Unlimited static bandwidth | React SPA at app.`{{DOMAIN}}` |
| API and ingest | Cloudflare Workers | 100,000 requests/day, 10 ms CPU per request | api. and in. subdomains |
| Relational data | Cloudflare D1 (SQLite) | 5 GB, 5M rows read/day, 100K rows written/day | Accounts, sites, security events, incidents |
| High-volume traffic analytics | Workers Analytics Engine | 100K data points written/day, 10K queries/day | Pageviews, request counts, bot counts |
| Cache, rate-limit counters, config | Workers KV | 1,000 writes/day | Site config cache only (read-heavy) |
| Sliding-window detection state | Durable Objects (SQLite-backed) | 100K requests/day, 100K rows written/day | Brute-force and rate counters per site |
| Scheduled jobs | Cron Triggers | A few triggers per account | Uptime checks, rollups, retention cleanup, digests |
| AI explanations | Workers AI | Daily free allowance | Plain-English incident summaries |
| Signup bot protection | Cloudflare Turnstile | Free | Signup, login and contact forms |
| GeoIP and ASN | `request.cf` object in Workers | Free on every request | Country, city, ASN, organisation of each visitor |
| Transactional email | Resend free tier (or Brevo) | Roughly 3,000 emails/month, ~100/day (verify) | Magic links, alerts, digests |
| Error tracking | Sentry free tier | Limited events/month | Platform errors only, never customer data |
| Source and CI | GitHub + GitHub Actions | Free for public repos; monthly minutes for private | Tests, lint, deploy |

### Designing within the write budget

The tightest limit is 100,000 D1 rows written per day across all customers combined, and each indexed column adds an extra written row. The agent must design for this from day one:

- **Traffic goes to Analytics Engine, not D1.** Every pageview and request becomes one Analytics Engine data point. Only security-relevant events are stored as D1 rows.
- **Attacks are aggregated, not stored per request.** A brute-force run of 10,000 attempts becomes one incident row plus counters updated by a Durable Object, flushed to D1 at most once per minute.
- **Batch inserts.** The ingest Worker buffers and writes events in batches.
- **Per-site daily quotas.** Free-plan sites get a stored-security-event quota (start at 2,000/day per site). Beyond it, events are counted and sampled, never dropped silently; the dashboard shows "sampling active".
- **A global budget guard.** A KV/Durable Object counter tracks today's platform-wide writes; at 80% it raises sampling across all free sites and emails `{{OWNER_EMAIL}}`.
- **Retention.** Raw security events 14 days, incidents 90 days, hourly aggregates 13 months.

### Scale-out path (still free)

If the platform outgrows one D1 database, shard security events into one D1 database per region or per tenant group (D1 is designed for many small databases). If compute outgrows Workers' free tier before revenue arrives, an Oracle Cloud Always Free ARM VM can run ClickHouse as an analytics backend. Treat it as a fallback only: free VMs can be reclaimed when idle and account approval is unreliable.

### Explicitly rejected

Vercel Hobby (bans commercial use), Supabase free (projects pause after a week of inactivity, unacceptable for a security monitor), Fly.io and Render free tiers (sleeping or removed), and any self-hosted VM as the primary host (one person cannot keep it patched and online 24/7).

## 5. Tech stack and repository structure

Everything is TypeScript in strict mode in one pnpm + Turborepo monorepo, except the PHP and Python connectors. Every choice below runs on Cloudflare's free tier.

| Layer | Choice | Why |
|---|---|---|
| Marketing site, blog, docs | Astro (static output), Tailwind CSS, MDX | Zero-JS HTML by default: the best possible SEO and Core Web Vitals |
| Dashboard | React + Vite, TanStack Router, TanStack Query, Tailwind, shadcn/ui | Fast SPA; no SEO needed behind login |
| Charts and map | Apache ECharts (or Recharts), self-hosted world TopoJSON | Rich visuals with no third-party calls |
| API | Hono on Workers, Zod validation | Tiny, fast, Workers-native |
| ORM | Drizzle ORM with D1, versioned SQL migrations | Typed queries, safe migrations |
| Auth | Better Auth (D1 adapter): magic links, passkeys, Google/GitHub OAuth, TOTP 2FA, organisations plugin | Passwordless avoids CPU-heavy password hashing inside the 10 ms free CPU limit, and is more secure |
| Ingest | Separate Hono Worker on in.`{{DOMAIN}}` | Isolated from the API so floods never affect the dashboard |
| Detection state | Durable Objects, one per site | Exact sliding-window counters |
| Testing | Vitest with the Workers pool, Playwright, k6 | Unit, integration, E2E and load tests |
| Local dev | Wrangler + Miniflare | Runs Workers, D1, KV and Durable Objects locally |
| Quality | ESLint, Prettier, TypeScript strict, Husky pre-commit | Consistency |

The dashboard calls the API on the same origin (app.`{{DOMAIN}}`/api/* routed to the API Worker). This avoids cross-site cookies and CORS for authenticated calls. Only the ingest endpoint allows cross-origin requests.

### Repository layout

```
/
├─ SPEC.md                  this document
├─ PROGRESS.md              agent-maintained milestone log
├─ apps/
│  ├─ marketing/            Astro site: landing, features, pricing, blog, docs, free tools
│  ├─ dashboard/            React SPA (app.{{DOMAIN}})
│  ├─ api/                  Hono Worker: auth, orgs, sites, queries, alerts
│  ├─ ingest/               Hono Worker: /v1/collect, /v1/events
│  └─ jobs/                 Cron Worker: uptime, rollups, retention, digests, scans
├─ packages/
│  ├─ shared/               Zod schemas, event types, constants
│  ├─ db/                   Drizzle schema, migrations, scoped data layer
│  ├─ detections/           rule engine, rule catalogue, fixtures, tests
│  ├─ explain/              plain-English templates + AI summariser
│  ├─ ui/                   shared components, design tokens
│  ├─ snippet/              browser snippet (<5 KB gzipped)
│  ├─ sdk-node/             Express, Fastify, Next.js middleware
│  ├─ sdk-php/              plain PHP and Laravel middleware
│  ├─ sdk-python/           Flask, Django, FastAPI middleware
│  ├─ edge-connector/       Cloudflare Worker template customers deploy in front of their site
│  └─ wordpress-plugin/     PHP plugin for wordpress.org
├─ infra/                   wrangler.toml files, D1 migrations, seed data
└─ .github/workflows/       CI and deploy pipelines
```

## 6. Connecting websites

Every site can be connected in at least one way, and methods can be combined. The browser snippet alone misses most attacks, because scanners and attack scripts never run JavaScript, so onboarding always recommends the strongest method the user can manage.

| Method | Who it suits | Setup | Sees visitors | Sees bots | Sees attacks | Sees logins |
|---|---|---|---|---|---|---|
| 1. Browser snippet | Anyone, any site builder (Wix, Squarespace, Webflow, Shopify) | Paste one `<script>` tag | Yes | Some (JS-capable bots only) | No | No |
| 2. WordPress plugin | WordPress sites (a huge share of small-business sites) | Install from wordpress.org, paste key | Yes | Yes | Yes (all PHP requests) | Yes |
| 3. Edge connector | Any site whose DNS is on Cloudflare (free) | "Deploy to Cloudflare" button, paste key | Yes | Yes | Yes (every request) | Partial (by login URL pattern) |
| 4. Server SDK | Developers (Node, PHP, Python) | npm install / Composer / pip + 3 lines | Yes | Yes | Yes | Yes (exact, with outcome) |
| 5. Log forwarding | VPS owners (Nginx, Apache) | Vector or Fluent Bit config we generate | Yes | Yes | Yes | No |

### Method 1: Browser snippet

```html
<script async src="https://in.{{DOMAIN}}/s.js" data-site="pk_live_xxxxxxxx"></script>
```

- Under 5 KB gzipped, async, no cookies, no localStorage, no fingerprinting. Wrapped in try/catch so it can never break the host page.
- Sends one beacon per page view via `navigator.sendBeacon` to `POST in.{{DOMAIN}}/v1/collect`: path, referrer, screen size, language, timezone, and headless signals (`navigator.webdriver`, missing plugins, impossible screen sizes).
- Unique visitors are counted Plausible-style: `hash(daily_salt + site_id + IP + user_agent)`, with the salt rotated and deleted every 24 hours. No visitor can be tracked across days or sites.
- The public key (`pk_`) is not secret. The ingest Worker accepts it only when Origin/Referer matches the site's verified domain, rate-limits per IP, and labels all snippet data as client-reported (untrusted).

### Method 2: WordPress plugin

- Hooks: `init` (request metadata), `wp_login`, `wp_login_failed`, `xmlrpc_call`, `user_register`, `set_user_role`, `activated_plugin`, `switch_theme`, `upgrader_process_complete`, plus REST API authentication failures.
- Sends events asynchronously (non-blocking `wp_remote_post` with a 1-second timeout, batched via a transient queue) so the site never slows down.
- Settings page: paste key, choose events, "Send test event" button, connection status.
- Must pass the wordpress.org plugin review: sanitise all input, escape all output, nonces on forms, GPL-compatible licence.

### Method 3: Edge connector (the most powerful free option)

A tiny Worker that the customer deploys on their own free Cloudflare account, in front of their site. It forwards each request to the origin unchanged and, via `ctx.waitUntil`, sends request metadata to the ingest API after the response, so it adds near-zero latency.

- Captured: method, host, path, query string (truncated to 1 KB, values of sensitive keys such as password, token, key, secret, card, email redacted), status, response time, bytes, user agent, IP, and Cloudflare's country, ASN and organisation.
- Fail-open: if the platform is unreachable, the site keeps working normally.
- Shipped as a "Deploy to Cloudflare" button so non-technical users click through instead of writing code. The setup wizard shows each step with screenshots.
- Optional later: block mode, where the connector checks a per-site blocklist (cached in the customer's own KV) and returns 403 to blocked IPs.

### Method 4: Server SDKs

```ts
import { monitor } from "@{{PRODUCT_NAME}}/node";
app.use(monitor({ siteKey: process.env.SITE_SECRET }));
// after login logic:
monitor.auth({ type: "login.failure", identifier: email, reason: "bad_password", req });
```

- Events: `request`, `auth.login.success`, `auth.login.failure`, `auth.logout`, `auth.password_reset`, `auth.mfa.failure`, `account.created`, `account.role_changed`, `admin.action`, `app.error`.
- Usernames and emails are never sent in clear: the SDK sends `HMAC-SHA256(site_salt, identifier)` plus a masked hint (`j***@g***.com`), so analysts can correlate attempts without the platform holding the address.
- Authenticated with the secret key (`sk_`): every request carries `X-Timestamp` and `X-Signature = HMAC-SHA256(sk, timestamp + body)`. The server rejects timestamps older than 5 minutes and replayed signatures.
- Batches events in memory and flushes every 5 seconds or 50 events, with a bounded queue so a platform outage never exhausts the customer's memory.

### Method 5: Log forwarding

The dashboard generates a ready-to-paste Vector (or Fluent Bit) config that tails Nginx/Apache access logs and posts batches to `in.{{DOMAIN}}/v1/logs` with the secret key. The ingest Worker parses combined log format and JSON log formats.

### Onboarding flow

1. Sign up (magic link, Google or GitHub). Turnstile protects the form.
2. Add site: enter the domain. Internationalised domains such as letsgotürkiye.com are normalised to Punycode internally and shown in Unicode.
3. Verify ownership by one of: DNS TXT record `{{PRODUCT_NAME}}-verify=<token>`, a `<meta>` tag on the homepage, or a file at `/.well-known/{{PRODUCT_NAME}}-verify.txt`. Re-verified weekly; active scans stop if verification is lost.
4. Choose a connection method. The wizard asks "What is your site built with?" and recommends the best one.
5. Live "waiting for first event" screen that turns green when data arrives, then a 60-second guided tour of the dashboard.

## 7. Data model and tenant isolation

All tenants share one D1 database, so isolation is enforced in code by a single scoped data layer and proven by tests. D1 (SQLite) has no row-level security, which makes this the most important design rule in the project.

### Isolation rules

1. Every tenant table has `org_id`; every site-level table also has `site_id`. Both are indexed together.
2. Only `packages/db` may import the raw database binding. An ESLint rule fails the build if anything else does.
3. All queries go through `db.forOrg(orgId)` (and `.forSite(siteId)`), which injects `WHERE org_id = ?` into every select, update and delete, and sets `org_id` on every insert.
4. Every API route resolves the session, checks membership and role, then checks `site.org_id === session.orgId` before any read.
5. IDs are UUIDv7 or ULID, never sequential, so they cannot be enumerated.
6. Automated isolation tests (Section 16) create two organisations and try every endpoint across the boundary. Any success fails CI.

### Core tables

| Table | Key columns | Notes |
|---|---|---|
| users, sessions, accounts, verifications | managed by Better Auth | Passkeys, OAuth links, TOTP secrets (encrypted) |
| organizations | id, name, plan, created_at | One per customer or agency |
| memberships | org_id, user_id, role | Roles: owner, admin, analyst, viewer |
| sites | id, org_id, domain_ascii, domain_display, public_key, secret_key_hash, verify_token, verified_at, methods, timezone, settings | Secret key stored only as a SHA-256 hash; shown once at creation |
| security_events | id, org_id, site_id, ts, source, type, severity, ip, country, asn, asn_org, user_agent, method, path, query_redacted, status, identifier_hash, identifier_hint, rule_ids, incident_id, raw (max 4 KB) | Only security-relevant events; 14-day retention |
| incidents | id, org_id, site_id, status, severity, title, attacker_key, first_seen, last_seen, event_count, techniques, summary_simple, summary_expert, ai_summary, actions | Status: open, acknowledged, resolved, false_positive; 90-day retention |
| notifications | id, org_id, incident_id, channel_id, sent_at, status | Delivery log |
| notification_channels | id, org_id, type, config_encrypted, verified_at | Tokens and webhook URLs encrypted with AES-GCM; key in a Worker secret |
| rule_overrides | org_id, site_id, rule_id, enabled, params | Per-site thresholds and disabling |
| lists | org_id, site_id, kind (allow/block), match (ip, cidr, asn, country, user_agent), value, reason, expires_at | Allowlists stop false positives (e.g. the owner's office IP) |
| uptime_state | site_id, status, since, last_latency_ms, tls_expires_at | Only state changes stored; individual checks go to Analytics Engine |
| scan_results | org_id, site_id, ts, kind, score, findings | Security headers, TLS, exposed files |
| rollups_hourly | org_id, site_id, hour, pageviews, visitors, bot_requests, attack_events, top_countries, top_paths | 13-month history beyond Analytics Engine's retention |
| audit_log | org_id, actor_id, action, target, ip, ts | Every settings change, key rotation, member change, export |
| ip_reputation | ip_or_cidr, score, categories, last_seen, seen_on_sites_count | Platform-wide threat intel; stores no tenant identity |

### Analytics Engine datasets

- **traffic**: one data point per request or pageview. Blobs: site_id (index), path, country, ASN, device class, bot class, status class. Doubles: response time, bytes.
- **uptime**: one point per check. Blobs: site_id, region. Doubles: latency, status code.

Analytics Engine queries always filter on `site_id` through the same scoped layer, because its SQL API has no tenant concept either.

## 8. Ingestion pipeline and enrichment

The ingest Worker answers every request with `202 Accepted` in under 50 ms and does the heavy work afterwards in `ctx.waitUntil`, so customer sites are never slowed down.

### Endpoints

| Endpoint | Used by | Auth | Limits |
|---|---|---|---|
| `POST /v1/collect` | Browser snippet | Public key + Origin match | 1 event per call, 2 KB |
| `POST /v1/events` | SDKs, WordPress plugin, edge connector | Secret key + HMAC signature | Up to 100 events, 256 KB per batch |
| `POST /v1/logs` | Vector / Fluent Bit | Secret key + HMAC signature | Up to 500 lines, 512 KB per batch |
| `GET /s.js` | Browser snippet file | None | Served with long cache headers and SRI hash published |

### Processing steps

1. **Authenticate.** Look up the key in a per-location Cache API entry (60-second TTL), falling back to D1. Reject unknown, revoked or unverified-site keys with 401. For HMAC calls, verify signature and timestamp window with constant-time comparison.
2. **Validate.** Parse with the shared Zod schemas from `packages/shared`. Strip unknown fields, truncate long strings, reject oversized payloads with 413.
3. **Rate limit.** Per key and per source IP, using the site's Durable Object counters. Excess returns 429 with `Retry-After`; floods are counted, not stored.
4. **Enrich.**
   - Snippet calls: the caller is the visitor, so country, city, ASN and organisation come free from `request.cf`.
   - Edge connector: it forwards its own `request.cf` values for the visitor.
   - SDK and log events: the visitor IP is inside the payload, so look it up in a free IP database (IPinfo Lite or DB-IP Lite, both free for country and ASN with attribution; verify current terms), cached via the Cache API.
   - Datacenter or hosting ASN flag, Tor exit node flag (official list refreshed hourly by cron), platform `ip_reputation` score.
5. **Classify bots** (Section 9.1).
6. **Detect.** Stateless signature rules run inline. Stateful rules (counts over time) are sent to the site's Durable Object.
7. **Store.** Every request/pageview becomes an Analytics Engine traffic data point. Only events that match a rule, or are auth/admin events, become `security_events` rows, buffered in the Durable Object and written to D1 in batches.
8. **Correlate.** The Durable Object groups related events into incidents (Section 9.4) and triggers notifications (Section 11).

### Data rules at ingest

- Full IPs are kept only on `security_events` (needed for blocking and investigation; lawful basis: legitimate interest in security). Analytics data stores only country, ASN and a daily-salted visitor hash.
- Query strings are stored redacted (sensitive parameter values replaced with `[REDACTED]`) and truncated, but attack payloads in non-sensitive parameters are kept so analysts can see the technique.
- Request bodies, cookies and Authorization headers are never accepted by any endpoint, even if a misconfigured client sends them.

## 9. Detection engine

Detections are data, not scattered code: each rule is a typed definition in `packages/detections`, with its own plain-English explanation, fix advice, MITRE ATT&CK and OWASP mapping, and positive and negative test fixtures. The engine always distinguishes an attempt from a possible success, because most traffic is attempts and crying wolf destroys trust.

### 9.1 Bot classification

Every request is labelled with one class:

| Class | How it is identified | Default treatment |
|---|---|---|
| Human | Runs JS, plausible browser signals, residential ASN, human-like pacing | Counted as visitor |
| Verified search engine | UA claims Googlebot, Bingbot, Applebot, DuckDuckBot, YandexBot, etc. AND reverse-then-forward DNS (via DNS-over-HTTPS to 1.1.1.1) or published IP ranges confirm it | Shown as good bot; important for the customer's SEO |
| AI crawler | GPTBot, ClaudeBot, CCBot, PerplexityBot, Bytespider, Amazonbot, Meta-ExternalAgent and similar | Own category with a robots.txt helper to allow or block them |
| SEO tool | AhrefsBot, SemrushBot, MJ12bot, DotBot | Shown separately |
| Monitoring / feed | Uptime monitors, RSS readers | Shown separately |
| Fake bot | Claims to be a search engine but DNS verification fails | Flagged (rule BOT-002) |
| Attack tool / scanner | Scanner signatures (rule WEB-009) or attack behaviour | Security event |
| Unknown automation | Headless signals, datacenter ASN, no JS, machine-like timing | Counted as bot, watched |

Bot lists live in `packages/detections/data/` and are refreshed by a weekly cron from public sources.

### 9.2 Rule definition format

```ts
export const AUTH_002: Rule = {
  id: "AUTH-002",
  name: "Credential stuffing",
  kind: "threshold",                  // signature | threshold | sequence | anomaly
  appliesTo: ["auth.login.failure"],
  groupBy: ["ip"],
  window: "10m",
  condition: { count: { gte: 20 }, distinct: { field: "identifier_hash", gte: 10 } },
  severity: "high",
  mitre: ["T1110.004"],
  owasp: ["A07:2021"],
  explain: {
    simple: "Someone is trying many different usernames and passwords from one place, probably from a leaked list.",
    expert: "{{count}} failed logins across {{distinct}} accounts from {{ip}} ({{asn_org}}) in {{window}}.",
  },
  fixes: ["Turn on 2FA for all admin accounts", "Block this IP", "Add rate limiting or a CAPTCHA on the login page"],
};
```

Customers can tune thresholds or disable a rule per site (`rule_overrides`). Sigma rule import is a Phase 3 feature.

### 9.3 Rule catalogue (v1.0)

| ID | Detection | Default logic | Severity | Mapping |
|---|---|---|---|---|
| AUTH-001 | Brute force on one account | ≥ 10 failures for one identifier in 10 min | High | T1110.001 |
| AUTH-002 | Credential stuffing | One IP, ≥ 20 failures across ≥ 10 identifiers in 10 min | High | T1110.004 |
| AUTH-003 | Password spraying | ≥ 30 identifiers failing from ≥ 5 IPs in 30 min, few attempts each | High | T1110.003 |
| AUTH-004 | Login success after failures | Success from an IP that had ≥ 5 failures in the prior 30 min | Critical (possible success) | T1078 |
| AUTH-005 | New-country login | Success from a country not seen for that identifier in 30 days | Medium | T1078 |
| AUTH-006 | Impossible travel | Two successes implying > 900 km/h | High | T1078 |
| AUTH-007 | Risky-network admin login | Admin login from Tor or a hosting ASN | Medium | T1078 |
| AUTH-008 | MFA fatigue | ≥ 5 MFA failures for one identifier in 10 min | High | T1621 |
| AUTH-009 | Privilege change | Role changed to admin/owner | High | T1098 |
| WEB-001 | SQL injection attempt | SQLi signatures in path or query (tautologies, UNION-based, time-based, stacked queries, encoded variants) | High | T1190, A03 |
| WEB-002 | Cross-site scripting attempt | Script tags, event handlers, javascript: URIs, encoded variants | Medium | T1190, A03 |
| WEB-003 | Path traversal / file inclusion | ../ sequences (raw and encoded), wrapper schemes, system file paths | High | T1190, A01 |
| WEB-004 | Command injection attempt | Shell metacharacters with command patterns | High | T1190, A03 |
| WEB-005 | SSRF attempt | Cloud metadata addresses, internal hosts, non-HTTP schemes in parameters | High | T1190, A10 |
| WEB-006 | Template / JNDI injection | `${jndi:` and template expression probes | Critical | T1190 |
| WEB-007 | Sensitive file probe | /.env, /.git/, config backups, /.aws/, phpinfo | Medium; Critical if response was 200 (exposed) | T1595, A05 |
| WEB-008 | Admin panel discovery | ≥ 5 distinct admin paths from one IP in 5 min | Low | T1595.003 |
| WEB-009 | Known scanner | UA of sqlmap, Nikto, Nuclei, WPScan, Acunetix, masscan, zgrab, ffuf, gobuster | Medium | T1595.002 |
| WEB-010 | Directory brute force | ≥ 50 404 responses from one IP in 5 min | Medium | T1595.003 |
| WEB-011 | Known CVE exploit path | Request matches the maintained exploit-path list (e.g. exposed PHPUnit eval-stdin.php, vulnerable plugin endpoints) | High | T1190 |
| WEB-012 | XML-RPC abuse | system.multicall or bursts on xmlrpc.php | High | T1110 |
| WEB-013 | Unusual HTTP methods | TRACE, or PUT/DELETE on sites that don't use them | Low | T1190 |
| WEB-014 | Possible web shell | Successful (200) requests to executable files in upload folders or known shell names | Critical (possible success) | T1505.003 |
| RATE-001 | Request flood | One IP > 300 req/min (tunable) | High | T1499 |
| RATE-002 | Traffic anomaly | Site traffic > 5× the 7-day same-hour median | Medium | T1499 |
| RATE-003 | Error spike | 5xx > 10% of requests over 5 min | Medium | — |
| BOT-001 | Aggressive scraper | Unverified bot > 60 pages/min | Low | T1593 |
| BOT-002 | Fake search-engine bot | Search-engine UA fails DNS verification | Medium | T1036 |
| ADMIN-001 | Plugin or theme change | WordPress plugin/theme installed or activated | Medium | T1505 |
| INT-001 | Known malicious source | IP reputation score ≥ 70 | Raises other alerts' severity | — |

Signature rules decode input first (URL, double-URL, HTML entities, Unicode) and match on the decoded form, to catch encoding evasions without matching benign traffic.

### 9.4 Incidents and risk score

- Events are grouped into one incident per attacker and site: by IP, widening to /24 or ASN when an attack is clearly distributed, closed after 30 minutes of inactivity.
- An incident lists every technique used, in kill-chain order: reconnaissance → exploitation attempt → possible access.
- Risk score 0–100 = rule base severity, plus modifiers: possible success (+30), malicious-IP reputation (+15), Tor or hosting ASN (+10), targets login or admin path (+10), repeated across multiple sites (+10). Allowlisted sources are suppressed entirely.
- Score bands: 0–24 Low, 25–49 Medium, 50–74 High, 75–100 Critical.
- Titles are generated: "Credential stuffing from 203.0.113.7 (hosting provider, Netherlands) — 412 attempts on 87 accounts".

### 9.5 False-positive control

- One-click "This is me / not an attack" adds an allowlist entry and marks the incident `false_positive`; those labels are reviewed to tune default thresholds.
- Every rule must ship with negative fixtures (normal traffic that must not fire), including search queries containing SQL words and blog posts containing code.
- Target: under 5% false-positive rate on real traffic from MenuBangla and LetsGoTürkiye before public launch.

### 9.6 Shared threat intelligence

When an IP attacks several customers, its platform-wide reputation rises and every customer benefits ("This IP attacked 14 other sites this week"). Only the IP, category and count are shared, never which sites were hit. Phase 3 adds honeypot sensors (built on the SENTINEL honeypot) as a first-party intelligence source.

## 10. Dashboard and user experience

The dashboard answers one question first, "Is my website OK right now?", then lets users drill down as far as they want. A global Simple / Expert toggle changes the depth of every screen: Simple shows plain-English cards and actions; Expert shows raw events, payloads, MITRE/OWASP mapping and query tools.

### Pages

| Page | Simple mode shows | Expert mode adds |
|---|---|---|
| All sites (org home) | One card per site: health grade, visitors today, open incidents, uptime | Cross-site attacker correlation |
| Site overview | Green/amber/red banner ("All good" / "2 things need attention"), security grade A–F, visitors, bot share, attacks today, world map | Request volume by status code, top attacked paths |
| Live | Scrolling feed of the last 100 requests, coloured human / bot / attack | Full request metadata, filter builder |
| Visitors | Countries map, top pages, referrers, devices, browsers, languages | Cities, ASNs, response times per page |
| Bots | Pie of bot classes, AI-crawler share, top bots, a robots.txt generator to allow/block AI crawlers | Per-bot request history, DNS verification results |
| Incidents | Queue sorted by risk, each with one-line plain-English summary | Filters by technique, MITRE tactic, ASN, country |
| Incident detail | What happened, how serious, did it succeed, what to do (checklist with fix guides) | Timeline, kill-chain stages, every raw event and payload, related IPs, IOC export (CSV/JSON/STIX later) |
| Attacker profile | Where it comes from, what it tried, "seen attacking N other sites" | ASN details, reputation history, full activity across this org's sites |
| Logins | Successful vs failed logins chart, risky logins list | Per-identifier history (hashed), geo-velocity view |
| Uptime & performance | Up/down status, response time, SSL certificate expiry countdown | Per-region latency, downtime log |
| Security scan | Grade A–F and a fix list: security headers, HTTPS/TLS, exposed files, cookie flags, software version disclosure, email security (SPF, DKIM, DMARC) | Raw header dump, scan history and diffs |
| Reports | Weekly email summary; printable monthly report | Custom date ranges, CSV export |
| Settings | Site details, connection status, notifications, team | API keys (rotate), rule tuning, allow/block lists, audit log, data export and account deletion |

All active scans are non-intrusive (normal GET requests a browser would make) and run only on verified domains.

### Design rules

- Every metric and term has a tooltip glossary entry ("What is an ASN?").
- Every empty state teaches: what will appear here and how to get it (e.g. "Connect the WordPress plugin to see logins").
- Light and dark themes; WCAG 2.2 AA contrast, full keyboard navigation, screen-reader labels on charts.
- Fully responsive: an owner checking from their phone sees the banner, incidents and one-tap actions first.
- Timestamps in the site's timezone with UTC on hover.
- Near-real-time: live views poll every 10 seconds (switch to Durable Object WebSockets later if needed).
- Global search bar: an IP, path, incident ID or country.
- Initial dashboard JavaScript bundle under 300 KB gzipped; routes code-split.
- Optional public status page per site (status.`{{DOMAIN}}`/<site>) with a "Monitored by `{{PRODUCT_NAME}}`" link, which also earns backlinks for SEO.

## 11. Alerts, explanations and response

Users are told about what matters, once, in words they understand, with a button to fix it. Alert fatigue is treated as a bug.

### Notification channels (all free)

- Email via Resend (or Brevo) for magic links, alerts, daily digest and weekly report.
- Telegram bot (free, instant, popular with small business owners).
- Discord and Slack incoming webhooks.
- Generic webhook with HMAC-signed JSON payload, for developers and future SOAR integrations.

### Routing and noise control

- Default routing: Critical and High → instant; Medium → daily digest; Low → dashboard only. Each user can change this per site.
- One notification per incident, plus one escalation if its severity rises. Never one message per event.
- Quiet hours per user (Critical still goes through).
- Per-channel rate cap (e.g. 20 messages/hour) with an "and 14 more" summary, which also protects the free email quota.
- Weekly report every Monday: traffic, bots, incidents, uptime, grade change, top 3 recommended fixes.

### Plain-English explanations

Every incident has three layers, generated in this order:

1. **Template summary (always).** From the rule's explain text with real numbers filled in. Works even when AI is unavailable.
2. **AI summary (optional, free tier).** Workers AI turns the incident into a 3–4 sentence analyst note: what the attacker was trying, whether it seems to have worked, and the priority fix. Results are cached on the incident and generated only for Medium and above to stay within the free allowance.
3. **Fix guides.** Step-by-step articles on the marketing site ("How to enable 2FA on WordPress", "How to block an IP in Cloudflare"), linked from each recommended action. These pages double as SEO content.

**Prompt-injection defence for the AI summary:** attackers control paths, query strings and user agents, so those fields are truncated, escaped and passed inside a clearly delimited data block with an instruction to treat them as untrusted data. AI output is display text only. It can never trigger an action, change a setting or be sent to another tenant.

### Response actions

| Action | Available with | How it works |
|---|---|---|
| Block IP / range / ASN / country | Edge connector, WordPress plugin | Added to the site's blocklist; the connector or plugin returns 403. Optional expiry (1h, 24h, 7d, permanent) |
| Auto-block | Edge connector, WordPress plugin | Opt-in per rule (e.g. auto-block credential stuffing for 24h) |
| Copy-paste block rule | Any method | Generated Cloudflare WAF expression, Nginx deny, Apache Require not ip, or fail2ban jail |
| Mark false positive / allowlist | Any method | Suppresses future matches (Section 9.5) |
| Export IOCs | Any method | CSV/JSON of IPs, user agents, paths |

**Safety rules for blocking:** never auto-block allowlisted sources, verified search-engine bots, or the IP of the logged-in owner making the change, and always show an "Undo" for 24 hours.

## 12. Platform security, privacy and UK legal

A security product that gets breached is finished, so the platform is built to OWASP ASVS Level 2 and pentested by its own founder before any customer joins. The biggest product-specific risk is that the dashboard displays attacker-controlled data from thousands of sites, which makes stored XSS through logs the number-one threat.

### Product-specific threats and controls

| Threat | Control |
|---|---|
| Stored XSS via logged payloads, paths or user agents | Render attacker data only as text (React escaping); ESLint bans `dangerouslySetInnerHTML` and `innerHTML`; strict nonce-based CSP as backup; dedicated XSS fixtures in E2E tests |
| Cross-tenant data leak | Scoped data layer + isolation test suite (Sections 7 and 16) |
| CSV/Excel formula injection in exports | Prefix cells starting with =, +, -, @, tab or CR with a single quote |
| SSRF through our own scanner, uptime checks or webhooks | Fetch only verified domains and public HTTPS webhook URLs; resolve and reject private, loopback, link-local and metadata addresses; no redirects to other hosts |
| Prompt injection into AI summaries | Section 11 controls; AI output is display-only |
| Fake events poisoning a customer's dashboard | HMAC-signed server events; snippet data labelled untrusted; Origin checks; per-key rate limits |
| Leaked site keys | Prefixed keys (`pk_live_`, `sk_live_`) so secret scanners spot them; one-click rotation; secret keys hashed at rest and shown once |
| Account takeover | Passwordless login; mandatory TOTP or passkey for owner/admin roles; magic-link rate limits per email and IP; new-device login email |

### Baseline controls

- Session cookies: `__Host-` prefix, HttpOnly, Secure, SameSite=Lax, rotated on login; 7-day idle and 30-day absolute expiry.
- CSRF: same-origin API, Origin header check and CSRF token on every state-changing request.
- Security headers on every response: HSTS (preload), CSP, `frame-ancestors 'none'`, X-Content-Type-Options, `Referrer-Policy: strict-origin-when-cross-origin`, Permissions-Policy, COOP/CORP.
- Zod validation on every input; parameterised queries only through Drizzle.
- Secrets only in Wrangler secrets; gitleaks in CI; nothing sensitive in the repo.
- Dependencies pinned with a lockfile; Renovate or Dependabot weekly; `pnpm audit` in CI; Subresource Integrity hash published for the snippet.
- Audit log for every privileged action, visible to org owners.
- Sentry and platform logs scrub IPs, keys and customer event data.
- `/.well-known/security.txt` and a responsible disclosure page; a public bug bounty once there is budget.
- Backups: D1 Time Travel point-in-time restore, plus a weekly encrypted export kept offline by the owner; restore tested every quarter.

### Privacy and UK legal checklist

This is a checklist for the build, not legal advice; get the final documents reviewed (university legal clinics and UK cyber accelerators can often help for free).

- [ ] Roles: the platform is controller for account data and processor for customers' website visitor data.
- [ ] Data Processing Agreement (UK GDPR Article 28) accepted at signup, with a public sub-processor list (Cloudflare, email provider, Sentry, IP database).
- [ ] Data residency: create D1 databases with the EU jurisdiction setting so stored data stays in the EU.
- [ ] Lawful basis: legitimate interests (security monitoring), with a written Legitimate Interests Assessment.
- [ ] Data Protection Impact Assessment before public launch (monitoring at scale warrants one).
- [ ] Privacy policy, terms of service, acceptable use policy (monitor only sites you own or are authorised to manage; never use data to attack anyone), cookie policy.
- [ ] Ready-made paragraph customers can paste into their own privacy policy.
- [ ] Self-service data export and account deletion; all tenant data purged within 30 days of deletion.
- [ ] Retention schedule enforced by cron (Section 4).
- [ ] Register with the ICO and pay the data protection fee once operating as a business.
- [ ] Computer Misuse Act 1990: active scans only on verified domains, documented in the terms.
- [ ] Marketing site uses no tracking cookies; it is monitored by the platform itself (dogfooding).
- [ ] For sites serving Turkish residents (e.g. LetsGoTürkiye), flag KVKK obligations for review before marketing in Türkiye.

## 13. SEO and the public marketing site

Google finds the product through three things: a technically perfect static site, free security tools people search for, and genuinely useful content. The dashboard itself is never indexed.

### Technical SEO requirements

- Astro static output: every public page is complete HTML with no client-side rendering needed. Lighthouse 95+ in all four categories.
- Core Web Vitals targets: LCP under 2.5 s, INP under 200 ms, CLS under 0.1 on mobile.
- Self-hosted fonts (`font-display: swap`), AVIF/WebP images with width/height set, no third-party scripts.
- Unique `<title>` (under 60 characters) and meta description (under 155) on every page; one `<h1>`; logical heading order.
- Canonical URL on every page; clean lowercase URLs with trailing-slash consistency; custom 404 page.
- `sitemap.xml` (auto-generated) and `robots.txt` allowing the marketing site; app., api. and in. subdomains send `X-Robots-Tag: noindex`.
- JSON-LD structured data: Organization, WebSite, SoftwareApplication (with free offer), BreadcrumbList, Article on blog posts.
- Open Graph and Twitter card tags, with OG images generated at build time per page.
- Internal linking: every feature, integration and blog page links to related pages and the signup.
- Submit to Google Search Console and Bing Webmaster Tools; ping IndexNow on deploy.
- Ready for later translation (hreflang), e.g. Bangla and Turkish versions.

### Site map

| Section | URLs | SEO purpose |
|---|---|---|
| Home | / | Brand + "website security monitoring" |
| Features | /features/attack-detection, /features/bot-detection, /features/login-security, /features/uptime, /features/security-scan | One page per search intent |
| Integrations | /integrations/wordpress, /wix, /shopify, /squarespace, /webflow, /nextjs, /laravel, /nginx, /cloudflare | "[platform] security monitoring" searches |
| Use cases | /for/restaurants, /for/travel-agencies, /for/online-shops, /for/agencies | Industry searches |
| Comparisons | /compare/wordfence-alternative, /compare/sucuri-alternative | High-intent "alternative" searches; honest and factual |
| Free tools | /tools/security-headers-checker, /tools/ssl-checker, /tools/email-security-checker (SPF/DKIM/DMARC), /tools/ai-crawler-robots-checker, /tools/user-agent-lookup | Link magnets; each ends with "monitor this 24/7 for free" |
| Learn | /learn/what-is-credential-stuffing, /learn/sql-injection, glossary pages | Educational searches, E-E-A-T |
| Fix guides | /guides/enable-2fa-wordpress, /guides/block-ip-cloudflare | Linked from alerts; long-tail searches |
| Blog | /blog/... | News, monthly attack reports |
| Docs | /docs/... | Developer searches, SDK reference |
| Trust | /pricing, /security, /privacy, /terms, /dpa, /about, /status | Conversion and trust |

Free tools only make the same passive requests a browser makes (headers, TLS handshake, public DNS records) and are rate-limited with Turnstile. Anything more intrusive, such as exposed-file checks, requires a verified site.

### Content and authority plan

- Two articles per week, each targeting one search intent, e.g. "how to tell if my website is being hacked", "who is visiting my website", "block AI crawlers robots.txt", "WordPress brute force attack".
- Author pages with real credentials (BSc Cyber Security) for E-E-A-T.
- A monthly "State of small-site attacks" report using anonymised, aggregated platform data. Original data is the strongest way to earn backlinks.
- Free backlink sources: wordpress.org plugin page, open-source SDKs and snippet on GitHub, Product Hunt launch, AlternativeTo, free G2/Capterra listings, "Monitored by" status-page badges, community posts on Reddit and Indie Hackers, university and cyber community features.
- Measure with Google Search Console plus the platform's own analytics on its marketing site.

## 14. Connecting MenuBangla and LetsGoTürkiye

MenuBangla and LetsGoTürkiye are the platform's first two customers: they provide the real traffic used to build, tune and prove every feature before public launch, and they become the first case studies on the marketing site. Both get the strongest free setup: DNS on Cloudflare with the edge connector, plus the browser snippet, plus a server SDK where the code allows.

### Step 1: Move both domains' DNS to Cloudflare (free, both sites)

1. Add each domain to a free Cloudflare account. For letsgotürkiye.com, Cloudflare uses the Punycode form; the platform must store and display both forms correctly.
2. Before switching nameservers, recreate every existing DNS record in Cloudflare. For LetsGoTürkiye this includes the Zoho Mail MX, SPF and DKIM records (and add a DMARC record), otherwise email breaks.
3. Change the nameservers at Hostinger (or MenuBangla's current registrar) to the two Cloudflare nameservers.
4. Turn on proxying (orange cloud) for the website records, SSL mode "Full (strict)", and "Always Use HTTPS".

### Step 2: LetsGoTürkiye

The planned stack is Next.js 14 with Tailwind and Supabase, hosted on Cloudflare Pages, Vercel or a VPS. Hosting on Cloudflare Pages keeps it free and puts it in the same ecosystem as the platform (Vercel Hobby forbids commercial use, which matters once the trip-builder earns money).

- [ ] Add the site in the dashboard; verify via DNS TXT record.
- [ ] Deploy the edge connector on the LetsGoTürkiye route.
- [ ] Add the browser snippet to the root layout (`app/layout.tsx`) with `next/script` and `strategy="afterInteractive"`.
- [ ] Add `@{{PRODUCT_NAME}}/node` Next.js middleware, and call `monitor.auth()` in the Supabase auth callbacks for login success, failure and password reset.
- [ ] Turn on the security scan and uptime monitoring; fix everything below grade A.
- [ ] Confirm the email security check passes (SPF, DKIM, DMARC for Zoho).

### Step 3: MenuBangla

Open question: what MenuBangla is built with and where it is hosted decides the extra connector. The edge connector and snippet work regardless once DNS is on Cloudflare.

| If MenuBangla is… | Connect with |
|---|---|
| WordPress | Edge connector + WordPress plugin (adds logins, admin changes, XML-RPC) |
| Node / Next.js | Edge connector + snippet + Node SDK |
| PHP or Laravel | Edge connector + snippet + PHP SDK |
| Static site or a site builder | Edge connector + snippet |
| On a VPS with Nginx/Apache | Edge connector + snippet + log forwarding |

- [ ] Add the site; verify via DNS TXT record.
- [ ] Install the connectors from the table above.
- [ ] Turn on security scan and uptime monitoring; fix everything below grade A.
- [ ] Use the verified-search-engine bot report to confirm Googlebot crawls the site regularly, which also supports MenuBangla's own Google ranking goal.

### Step 4: Validate detections safely on your own sites

You own both sites, so testing them is authorised, but your hosting providers' terms still apply and production users must not be affected.

- Prefer a staging copy of each site (e.g. a staging. subdomain on a free Pages preview) for attack simulation.
- Generate each rule's trigger with low-rate, controlled tests (Burp Suite, sqlmap at minimal level and risk, Nmap, Nuclei with a small template set), and confirm the matching incident, severity and plain-English text appear.
- Record each test in a `detection-validation.md` table: rule, test performed, expected result, actual result, date.
- Run two weeks of normal traffic through both sites and review every alert, aiming for the under-5% false-positive target before launch.

### Acceptance criteria

Both sites show live traffic, bots and a security grade; at least 25 of the 30 v1.0 rules have been triggered by controlled tests and confirmed; alerts arrive on Telegram and email within 60 seconds; and nothing on either site is measurably slower (Lighthouse score unchanged within 2 points).

## 15. Roadmap and milestones

Phase 1 delivers a launchable v1.0 in about 16 weeks of part-time work (roughly 15 hours a week); each milestone ends with tests passing, PROGRESS.md updated and a review stop.

> Drafted by the agent on 2026-10-03 at the owner's request (the original roadmap figure was lost in transfer). See `docs/decisions/0003-roadmap-drafted.md`.

### Phase 1 — v1.0 (weeks 1–16)

| Milestone | Weeks | Scope | Acceptance criteria |
|---|---|---|---|
| **M0 Foundations** | 1–2 | pnpm + Turborepo monorepo, strict TypeScript, ESLint (raw-DB-binding ban, `dangerouslySetInnerHTML`/`innerHTML` ban), Prettier, Husky; `packages/shared` (IDs, constants, free-tier limits); `packages/db` (Drizzle schema for all Section 7 tables, first migration, scoped data layer `forOrg`/`forSite`); tenant isolation test harness; free-tier budget simulation script; API, ingest and jobs Worker skeletons with health routes and security headers; wrangler configs; CI (lint, typecheck, test, gitleaks); ADRs | `pnpm lint`, `pnpm typecheck`, `pnpm test` green; isolation suite proves org A cannot read, update, delete or insert into org B; ESLint fails on a raw D1 import outside `packages/db`; budget simulation under 60% of every limit |
| **M1 Accounts, orgs and sites** | 3–4 | Better Auth (magic link, Google/GitHub OAuth, passkeys, TOTP), Turnstile, organisations and roles, session/CSRF/header controls (Section 12); add site with IDN → Punycode; ownership verification (DNS TXT, meta tag, well-known file) and weekly re-verify cron; `pk_`/`sk_` key issue, hash-at-rest and rotation; audit log; dashboard shell (React + Vite, Simple/Expert toggle, light/dark, empty states) | Sign up → create org → add and verify a site end to end in Playwright; every new route covered by isolation tests; owner/admin cannot skip 2FA |
| **M2 Ingest and first data** | 5–7 | Ingest Worker (`/v1/collect`, `/v1/events`, `/s.js`), key auth with Cache API, HMAC + timestamp + replay checks, Zod validation, rate limits, enrichment (`request.cf`, IP DB, hosting/Tor flags), bot classification (Section 9.1), Analytics Engine writes; browser snippet (<5 KB gz); edge connector + "Deploy to Cloudflare"; Node SDK (Express, Fastify, Next.js); dashboard: site overview, Live, Visitors, Bots, "waiting for first event" | Snippet, edge connector and Node SDK each deliver events locally and on staging; ingest p95 < 50 ms locally (k6); CPU per batch within the 10 ms free limit; snippet size check in CI |
| **M3 Detection and incidents** | 8–10 | Rule engine (signature, threshold, sequence, anomaly), decoding pipeline, all 30 v1.0 rules with positive and negative fixtures, per-site Durable Object (sliding windows, event buffer, batched D1 flush, per-site quota and sampling, global write budget guard), incident correlation and risk score, allow/block lists, rule overrides; dashboard: Incidents, Incident detail, Attacker profile, Logins | 95% coverage in `packages/detections`; every rule fires on its positive fixtures and stays silent on negatives; XSS payloads render as inert text in E2E |
| **Gate A — real traffic** | end of week 10 | MenuBangla and LetsGoTürkiye connected (Section 14 steps 1–3); two-week false-positive review starts | Both sites show live traffic, bots and incidents in production |
| **M4 Alerts, explanations and response** | 11–12 | Email (Resend), Telegram, Discord, Slack, signed webhook; routing, quiet hours, per-channel caps, one-per-incident + escalation; template summaries, Workers AI summaries with prompt-injection defence; copy-paste block rules (Cloudflare, Nginx, Apache, fail2ban); edge connector block mode + auto-block with safety rules and 24 h undo; IOC export with formula-injection guard | Alert arrives on Telegram and email within 60 s of a Critical incident; no more than one message per incident plus one escalation |
| **M5 Uptime, scans, reports and operations** | 13–14 | Jobs Worker: uptime checks, TLS expiry, security scan (headers, TLS, exposed files, cookie flags, version disclosure, SPF/DKIM/DMARC) with SSRF guard; hourly rollups, retention cleanup, Tor/bot list refresh; weekly report and daily digest; Uptime, Security scan, Reports, Settings pages; free-tier usage page with 70%/90% warnings; data export and account deletion | Detection validation on staging copies: ≥ 25 of 30 rules triggered and recorded in `detection-validation.md`; retention cron proven by test |
| **M6 Marketing site, SEO and launch hardening** | 15–16 | Astro site per Section 13 site map (home, features, integrations, use cases, comparisons, free tools, learn, guides, docs, trust, legal pages); structured data, sitemap, OG images, IndexNow; security.txt; ZAP baseline, Semgrep; manual ASVS L2 pentest recorded in `SECURITY-REVIEW.md`; legal checklist (Section 12) | Lighthouse 95+ on every marketing template; no open high/critical findings |
| **Gate B — public launch** | end of week 16 | Definition of done (v1.0 launch), Section 17 | All boxes ticked; under 5% false positives across both sites over two weeks |

### Phase 2 — reach (after launch)

WordPress plugin (wordpress.org submission), PHP SDK (plain PHP, Laravel), Python SDK (Flask, Django, FastAPI), log forwarding (`/v1/logs`, Vector and Fluent Bit config generator), public status pages, Bangla and Turkish marketing translations, monthly "State of small-site attacks" report.

### Phase 3 — depth

Full WAF / reverse proxy mode, Sigma rule import, honeypot sensors (SENTINEL) as first-party intel, STIX export, Durable Object WebSockets for live views, D1 sharding when needed.

Gate A is the first proof the platform works on real traffic; nothing public launches until Gate B. If MenuBangla turns out to be a WordPress site, pull the WordPress plugin forward from Phase 2 into Milestone 3.

## 16. Testing, quality and deployment

Nothing merges unless lint, type checks, all tests, the tenant isolation suite and the size and performance budgets pass in CI.

### Test suites

| Suite | Tool | What it proves | Gate |
|---|---|---|---|
| Unit | Vitest | Parsers, redaction, scoring, every detection rule with positive and negative fixtures | 90% coverage overall, 95% in packages/detections |
| Integration | Vitest + Workers pool (local D1, KV, Durable Objects) | Ingest → detect → store → incident flows | All pass |
| Tenant isolation | Vitest, generated from the API route registry | No route returns or changes another org's data | Zero failures, every route covered |
| End-to-end | Playwright | Signup → add site → verify → first event → incident → alert; XSS payloads render as inert text | All pass on Chromium, Firefox, WebKit |
| Accessibility | axe in Playwright | WCAG 2.2 AA on key pages | Zero serious violations |
| SEO/performance | Lighthouse CI | Marketing pages | 95+ in every category |
| Snippet budget | Size check | Snippet stays small | Under 5 KB gzipped |
| Security | Semgrep, gitleaks, pnpm audit, OWASP ZAP baseline on staging | No high findings, no secrets | Zero high/critical |
| Free-tier budget | Simulation script | Projected daily D1 writes, Worker requests, AE points for 100 sites at realistic traffic | Under 60% of every free limit |
| Load | k6 against local Miniflare (and a short, small run on staging) | Ingest stays fast under bursts | p95 under 50 ms locally |

Load tests run mainly locally, because a big test against staging would burn the free daily quotas.

### Pre-launch manual pentest

Work through the OWASP ASVS Level 2 checklist against staging with Burp Suite: authentication and session handling, access control (IDOR and tenant crossing on every ID parameter), stored XSS via ingested events, CSRF, SSRF via scans and webhooks, key handling and rate limits. Record findings and fixes in `SECURITY-REVIEW.md`.

### Environments and CI/CD

| Environment | Where | Data | Indexed |
|---|---|---|---|
| Local | Wrangler + Miniflare | Seed data | No |
| Staging | Separate Cloudflare resources on staging. subdomains | Synthetic + test events from your sites' staging copies | No (noindex) |
| Production | Cloudflare Pages + Workers on `{{DOMAIN}}` subdomains | Real | Marketing site only |

1. Pull request: lint, type check, all test suites, build, Lighthouse CI, and a Pages preview deployment.
2. Merge to main: automatic deploy to staging, D1 migrations applied first.
3. Version tag (v1.2.0): production deploy. Migrations follow expand-then-contract so old and new code both work during rollout. Rollback with Workers versioned deployments and Pages rollback.
4. Secrets set with `wrangler secret put` per environment, never in CI logs.

### Operating the platform

- Super-admin console at admin.`{{DOMAIN}}` behind Cloudflare Zero Trust Access (free for small teams) plus MFA.
- A free-tier usage page showing today's D1 writes, Worker requests and AE points against the limits, with email warnings at 70% and 90%.
- The platform monitors its own marketing site and API, plus a free external uptime monitor watches the platform itself.
- Workers logs (free tier keeps a few days) for debugging; Sentry for errors.
- A short incident runbook for the platform itself: detect, contain, notify affected customers, post-incident review.

## 17. Agent working rules and definition of done

The AI coding agent follows these rules on every task; they exist to keep a large build coherent, secure and free.

### Working rules

1. Read SPEC.md and PROGRESS.md at the start of every session. Work on one milestone at a time.
2. Before coding a milestone, post a plan: scope, files to create or change, schema changes, risks to the free-tier budget. Wait for approval if anything conflicts with Section 3.
3. Write tests with the code, never after. Every detection rule ships with positive and negative fixtures.
4. Never introduce a paid service, a service banning commercial use, or a dependency with a non-permissive licence (GPL only inside the WordPress plugin).
5. Never bypass `packages/db` scoping, never use `dangerouslySetInnerHTML`, never log secrets or customer event data.
6. Small, focused commits with conventional commit messages (`feat(ingest): ...`).
7. Keep a `docs/decisions/` folder of short Architecture Decision Records for every significant choice or deviation from this spec.
8. When a free-tier limit, API behaviour or library version is uncertain, check the official documentation and record the finding rather than assuming.
9. Ask instead of guessing when the spec is ambiguous.
10. After each milestone: run every suite, update PROGRESS.md (done, deviations, known issues, next steps), and stop for review.

### Definition of done (every feature)

- [ ] Meets the acceptance criteria of its milestone.
- [ ] Unit, integration and (if user-facing) E2E tests written and passing.
- [ ] Tenant isolation tests cover any new route.
- [ ] Works in Simple and Expert mode, light and dark theme, mobile and desktop.
- [ ] Accessible (axe clean) and has a helpful empty state.
- [ ] No new free-tier risk, or the budget simulation is updated and still under 60%.
- [ ] Security reviewed against Section 12; no new high findings.
- [ ] Documented: user-facing docs page or guide updated, and PROGRESS.md updated.

### Definition of done (v1.0 launch)

- [ ] Milestones 0–6 complete.
- [ ] MenuBangla and LetsGoTürkiye acceptance criteria met (Section 14).
- [ ] Pre-launch pentest done, no open high or critical findings.
- [ ] Legal checklist complete (Section 12).
- [ ] Marketing site live on `{{DOMAIN}}`, submitted to Search Console, Lighthouse 95+.
- [ ] WordPress plugin submitted to wordpress.org (Phase 2 item; required here only if pulled forward into M3, see Section 15).
