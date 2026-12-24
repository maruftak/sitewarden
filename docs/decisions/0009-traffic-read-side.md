# 0009 — Traffic read side, local mirror, snippet hosting, SDK and connector

- Status: accepted (2026-10-04). MVP Step 2 (rest of M2).

## Decisions

1. **One traffic layout** (`packages/shared/src/traffic.ts`): 13 named blobs and 4 doubles. Ingest writes through `toDataPoint`; the API reads through `aeColumn`. They can't drift apart. Two blobs were added since ADR 0008: `botName` (blob12) and `rules` (blob13, matched rule ids, filled by M3).
2. **Analytics Engine reads** (`apps/api/src/lib/traffic/ae.ts`). The SQL API has no bind parameters, so only fixed column names and validated values are interpolated: UUIDv7 site ids, integer times and limits, enumerated dimensions and ranges. Tests prove injection-shaped input is rejected. Responses are cached per location (60 s for reports, 10 s for live) to stay within 10,000 queries/day. Needs `CF_ACCOUNT_ID` and a read-only `CF_API_TOKEN` (Wrangler secrets); without them the dashboard says "analytics isn't configured" (503) instead of failing.
3. **Local development mirror.** Analytics Engine can't be queried locally. With `DEV_TRAFFIC_MIRROR=1` the ingest Worker also writes each point to a D1 table `dev_traffic`, and the API reads it through the same `TrafficStore` contract. Both Workers refuse the mirror when `ENVIRONMENT` is staging or production (tested). The table exists in production but stays empty. It is site-indexed like Analytics Engine; the API proves the site belongs to the caller's org before any read.
4. **Search-engine verification:** reverse DNS must land under the engine's domain, and forward DNS must return the same IP. Verdicts are cached 24 h per location. A cache miss never delays the request; the first sighting stays "claimed". At most 5 verifications per invocation (subrequest cap). DNS errors are not cached.
5. **Snippet hosting:** the dashboard build compiles the snippet and serves it as a static asset at `/s/v1.js` (Pages: free and unlimited, ADR 0004 §1). The SRI hash is published on the Connect page. The path is versioned: a new snippet version gets a new path, so pinned hashes never break. `public/_headers` gives `/s/*` CORS, a cross-origin resource policy and an immutable cache. `VITE_INGEST_URL` sets where beacons go.
6. **Node SDK:** batches every 5 s or 50 events, bounded queue of 1,000 (oldest dropped and counted), retries on network errors, 5xx and 429, drops on other 4xx. Usernames and emails are HMAC'd with the site's signing key on the customer's server and sent with a masked hint. The query string is redacted before it leaves. Contract tests run the ingest Worker's own signature check and schema on SDK output. Next.js middleware can't see the response status (it runs first), so those events have none.
7. **Edge connector:** fail-open proxy on the customer's own account. Events are micro-batched per isolate (one Durable Object call per 25 requests or 10 s), then the connector's Durable Object folds routine traffic into counts and sends every `FLUSH_MINUTES` (default 5). Errors, writes, login pages, suspicious query strings and attack tools go within 10 s, individually and with the redacted query. Snippet beacons on the site's own domain go to `/_sitewarden/collect` and ride in these batches. Kept in memory: an eviction can lose one interval of routine counts, never the site.
8. **Charts** are hand-built SVG (no chart library): one y-axis, validated series colours for light and dark, hover and keyboard read-out, a table view. The JS budget stays at 147 KB gzipped against 300 KB.

## Deviations from SPEC

- No world map yet; countries are a ranked list with names and flags. A self-hosted map can come with M5's reports.
- SDK events get country from `CF-IPCountry` when the customer's site is behind Cloudflare, otherwise none. A free IP database can't be imported into D1 within the 100,000 rows/day write limit; revisit with real traffic (Gate A).
- "Deploy to Cloudflare" needs a public repository; until then the Connect page shows manual steps.
