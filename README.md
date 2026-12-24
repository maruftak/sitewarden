# SiteWarden

**Website security monitoring for small businesses.** Connect a site in a few
minutes and see who visits, which bots crawl it, and every attack attempt —
each one explained in plain English, with the exact fix.

SiteWarden is a small, self-contained SOC (security operations centre) for
sites that are too small for a SIEM but still get attacked. Cloudflare, Sucuri
and Wordfence protect sites but explain little; Wazuh and Splunk explain
plenty but are far too much for a shop owner. SiteWarden sits in between: it
watches the traffic, groups attack attempts from one source into a single
incident, scores the risk, and tells you what happened and what to do.

It runs entirely on free tiers (Cloudflare Workers, D1, Pages), so a beta
costs nothing but a domain to run.

> **Status:** pre-launch. The engine, dashboard, connectors and marketing site
> are built and tested; see [`PROGRESS.md`](PROGRESS.md) for exactly what is
> done and what is still open.

---

## See it running

The whole product runs on your own computer, with a sample website that has
just been attacked. No account, no Cloudflare, nothing leaves the machine.

```sh
pnpm install
pnpm demo
```

Then open <http://localhost:8020> — you are signed in already, looking at a
bakery's week: ordinary visitors, a few bots, and three incidents (a scanner
sweeping for secrets, a SQL-injection probe, and a brute-force login). Stop it
with `Ctrl+C`; everything it wrote is in `.demo/`.

`pnpm demo --empty` starts it with no sample website, as a new user would
first see it.

---

## How it works

A site sends SiteWarden a stream of events — a request was served, a login
failed, a plugin changed. The **ingest** Worker checks each event's signature,
runs it through the detection engine, and groups anything suspicious into
incidents stored per site. The **dashboard** reads those back. Nothing about a
visitor is kept beyond what a security log needs, and every read proves the
site belongs to the person asking first.

```
your website ──(connector)──▶  ingest Worker  ──▶  detections  ──▶  D1 (incidents)
                                                                        │
          dashboard  ◀──  api Worker  ◀─────────────────────────────────┘
```

You connect a site with **one connection code** and **one ownership check** —
no DNS editing — using whichever connector matches your stack:

| Connector                       | For                       | What it sees                           |
| ------------------------------- | ------------------------- | -------------------------------------- |
| **WordPress plugin**            | WordPress sites           | requests, logins, plugin/theme changes |
| **Cloudflare Worker**           | sites behind Cloudflare   | every request at the edge              |
| **Node package** (`sitewarden`) | Express, Fastify, Next.js | requests, and logins you report        |
| **Server agent**                | Nginx, Apache, Caddy      | requests, read from the access log     |
| **Snippet**                     | any site                  | page views, in the browser             |

The connectors all speak one signed event format and share a set of test
vectors, so WordPress (PHP), the agent (Python) and the Workers (TypeScript)
all agree byte for byte.

## What it detects

30+ rules across four kinds — signatures (SQL injection, XSS, path traversal,
web shells, sensitive-file probes), thresholds (brute force, scanners,
floods), sequences (a login that worked right after a run of failures), and a
traffic anomaly rule. Each rule carries a plain-English explanation and the
fix; attempts from one source over time become **one incident**, scored 0–100
and mapped to MITRE ATT&CK and OWASP for people who want that. The rules live
in [`packages/detections`](packages/detections).

---

## Layout

A pnpm + Turborepo monorepo, strict TypeScript throughout.

```
apps/
  ingest      Worker that takes signed events, runs detection, writes incidents
  api         Worker behind the dashboard (auth, sites, incidents, traffic)
  jobs        scheduled Worker: uptime, TLS expiry, weekly scan and reports
  dashboard   the React/Vite app site owners log into
  site        the public marketing site (Astro)
packages/
  detections  the rule engine and the 30+ rules
  shared      the event format, signing, connection codes, shared test vectors
  db          Drizzle schema and per-tenant scoped queries (D1)
  net         DNS and ownership verification
  notify      incident alert messages
  scanner     the weekly security scan
  snippet     the browser page-view beacon
  sdk-node    the Node connector, published as `sitewarden`
  edge-connector  the Cloudflare Worker connector
connectors/   the WordPress plugin, agent, Node and Worker builds + their tests
```

## Working on it

Requires **Node 22+** and **pnpm 11**.

```sh
pnpm install
pnpm test          # every package's tests
pnpm lint          # eslint across the repo
pnpm typecheck     # tsc across the repo
pnpm build         # build everything
pnpm demo          # the local demo above
```

Tests live next to the code they cover ([Vitest](https://vitest.dev), on the
Cloudflare Workers pool where a Worker is involved). The connectors also have
PHP and Python tests under `connectors/`. Design decisions are recorded as
ADRs in [`docs/decisions`](docs/decisions), and the full specification the
project was built from is [`SPEC.md`](SPEC.md).

See [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request, and
[`SECURITY.md`](SECURITY.md) to report a vulnerability.

## Deploy

Frontend and site to Cloudflare Pages, the three Workers to Cloudflare, the
database to D1 — all on the free tier. The steps are in
[`docs/deploy.md`](docs/deploy.md), which also has a
[run-your-own-instance](docs/deploy.md#running-your-own-instance) guide for
self-hosting under the AGPL.

## Licence

[GNU AGPL v3](LICENSE). The connectors you install on your own site are more
permissive so they can go anywhere: the Node and Cloudflare connectors are
MIT, and the WordPress plugin is GPL-2.0-or-later (as WordPress requires).
