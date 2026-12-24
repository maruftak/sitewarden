# Gap analysis

What stands between SiteWarden as it is and people actually using it day to day.
Written 2026-12-24, after getting the connectors, docs and CI ready. Grounded in
the code and in an end-to-end trial against a local copy of a real site.

## Where it's already strong

- The detection engine is thorough and well tested (30+ rules, 300+ tests), and
  the plain-English incidents are genuinely better than the competition's.
- Connecting a site is now a one-code, five-minute job on WordPress, Cloudflare,
  Node and server logs, with one signed event format shared across three
  languages and verified by shared test vectors.
- Tenant isolation, signing, replay protection and the free-tier budget are
  taken seriously and covered by tests.
- A real-site trial found **zero false alarms** on ordinary traffic and the
  right incident for scanner, SQL-injection and brute-force probes.

## Gaps that matter for real use

Roughly in priority order.

### 1. Blocking on log-agent sites (Node now done)

_Node done (2026-12-24)._ "Block this address" is enforced on **Cloudflare** (the edge connector), **WordPress** (the plugin), and now the **Node package** — `createMonitor({ ..., block: true })` turns away blocked addresses with a 403, with the list refreshed in the background, allow entries winning, and fail-open throughout. The **server-log agent** still only observes, because it reads logs after the fact and can't answer a request inline. The fit there is to generate fail2ban or nftables rules from the block list that the owner applies to their own firewall — left for later, as it touches the host's own system.

### 2. The geo-based login rules are blind without Cloudflare — addressed

_Done (2026-12-24)._ AUTH-005 (login from a new country) and AUTH-006
(impossible travel) need a country for each login, but the WordPress plugin, the
log agent and Node off Cloudflare send none, so those rules never fired there.
Ingest now fills in country and ASN for auth events that arrive without one, from
Team Cymru's free IP-to-ASN service over DoH, cached per address and budgeted so
the cost falls on rare login events. A country sent by the connector always
wins. Still open if wanted: enrich ordinary (non-auth) traffic too, so "where
your visitors are" is fuller on those connectors — left out for now to keep the
subrequest budget for logins.

### 3. An API-only backend looks empty — addressed

_Done (2026-12-24)._ On a site that serves JSON rather than HTML, "Page views"
already relabels to "Requests"; the overview now also shows a one-line hint on
the "Visitors" tile ("No page views to count from") when there is request
traffic but no page views, so the 0 no longer reads as broken.

### 4. Alert channels — already covered

Email, Telegram, Slack, Discord and signed webhooks are all implemented and
tested (proper per-service payloads, incoming-webhook URL validation, mention
suppression). No gap here; listed only so it isn't mistaken for one.

### 5. The self-hosting story — addressed

_Done (2026-12-24)._ `docs/deploy.md` now has a "Running your own instance"
guide: fork, one Cloudflare account, what you can't skip (D1/KV/Analytics, the
two secrets, one sign-in method and a mail sender) versus what you can leave out
at first (Turnstile, Telegram, the CI pipeline), and the by-hand `wrangler
deploy` commands. The README links to it. Still worth adding later: a one-command
local-to-cloud bootstrap script.

### 6. No account or billing for a hosted product

The pricing page describes a free product; there's no paid tier or billing. Fine
for a beta, but if this is to be a business there's no money path yet, and the
"free forever vs paid" line isn't drawn. A decision, not necessarily code, for
now.

### 7. Validation breadth — partly addressed

The end-to-end trial covered a PHP/Node business site, and there's now a
committed regression test for a content-site shape (asset-heavy page loads, a
verified Googlebot, 404s, sitemap and feed, a login — all raising no alarms).
Before a wide launch it's still worth running the live trial against a couple
more stacks (a busy WordPress blog, an API-only service) to find false positives
that only show up on traffic you didn't imagine.

## Smaller gaps and nice-to-haves

- **Public status page and badge** a site owner can embed ("protected by…",
  uptime), which doubles as marketing.
- **WordPress core-file integrity check** — a high-value, WordPress-specific
  signal the plugin is well placed to add.
- **Mobile dashboard polish** — the header wraps awkwardly on small screens.
- **A "send a test attack" button** on the Connect page, so an owner can see an
  incident appear without waiting to be attacked.
- **Reserve the names** `sitewarden` on npm and PyPI (both free as of writing)
  so the connector install paths can't be taken.
- **Internationalisation** — the product is English-only; the plain-English
  incidents are the hardest part to translate well.

## Owner items that aren't code

These are the same launch items in `PROGRESS.md`, still open and only the owner
can do them: choose a domain, create the Cloudflare and third-party accounts,
get the legal pages reviewed and register with the ICO, and clear the GitHub
Actions billing block (or make the repo public, which gives free Actions) so CI
can run.
