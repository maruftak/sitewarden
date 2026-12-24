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

### 1. Blocking is monitor-only on Node and log-agent sites

"Block this address" is enforced on **Cloudflare** (the edge connector returns 403) and **WordPress** (the plugin returns 403), but the **Node package** and the
**server-log agent** only observe — they can't turn an attacker away. The
incident UI already offers "Block it in your own firewall or server instead", so
this is honest, but it means a plain Express or log-agent site gets detection
without protection. Options: a small middleware block mode in the Node package
(check the blocklist, return 403), and for the agent, generate fail2ban or
nftables rules the owner can apply.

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

### 3. An API-only backend looks empty

On a site that serves JSON rather than HTML (an API behind the Node package),
"Visitors" and "Page views" are correctly 0 — but a new user reads that as
broken. Either detect that a site is API-only and hide/relabel those tiles
("Requests" instead), or show a one-line hint explaining why.

### 4. Alert channels people actually use

Webhooks, email and Telegram exist. The two channels small teams ask for first
are **Slack** and **Discord**; a native option for each (not just a raw webhook)
would remove a real adoption blocker. The webhook payload and signature are
already there to build on.

### 5. The self-hosting story is unfinished

The connectors point at a dashboard URL, which implies a hosted service, but the
repo is the whole platform. It isn't clear whether someone can stand up their
own instance. A short "run your own SiteWarden" guide (the Workers, D1, the
secrets, the one required external account) would open the project to the
self-hosting audience an AGPL tool attracts — or, if hosted-only is the
intent, say so plainly in the README.

### 6. No account or billing for a hosted product

The pricing page describes a free product; there's no paid tier or billing. Fine
for a beta, but if this is to be a business there's no money path yet, and the
"free forever vs paid" line isn't drawn. A decision, not necessarily code, for
now.

### 7. Validation breadth

The false-alarm and detection checks so far are against one site shape (a
PHP/Node business site). Before a wide launch, run the same trial against a few
different stacks (a static site, a busy WordPress blog, an API-only service) to
find the false positives that only show up on traffic you didn't imagine.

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
