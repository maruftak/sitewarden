# 0008 — Ingest core: keys, signatures, Analytics Engine layout

- Status: accepted (2026-10-04). MVP sprint Step 1 (first part of M2).
- Context: SPEC §6 and §8. Step 1 builds `/v1/collect` (browser snippet) and `/v1/events` (SDKs), enrichment, bot classes and Analytics Engine writes. Detection rules, Durable Objects and D1 security events come in M3.

## Decisions

1. **Server-event signatures use the stored hash as the HMAC key.** The platform stores only `SHA-256(sk_live_…)` (SPEC §7), so it cannot compute an HMAC keyed by the raw secret. SDKs derive `signingKey = hex(SHA-256(sk))` once and send `X-Site-Key: pk_live_…`, `X-Timestamp` (ms) and `X-Signature = hex(HMAC-SHA256(signingKey, timestamp + "." + body))`. Consequence: someone who steals the database could forge server events for a site (not read anything). Key rotation fixes it. Encrypting the raw secret with a Worker secret would remove even that; revisit before launch (SECURITY-REVIEW).
2. **Replay guard is per Cloudflare location for now.** A seen signature is cached for 5 minutes with the Cache API. A replay sent to a different location inside 5 minutes would get through. The per-site Durable Object in M3 makes this global.
3. **Key lookups are cached for 60 seconds per location, including misses**, so floods of unknown keys never reach D1. A rotated or deleted key can keep working for up to 60 seconds in a location.
4. **Rate limits use the Workers Rate Limiting binding when present** (30 per 10 s per IP, 600 per minute per key) and fall back to an in-isolate sliding window. The docs (checked 2026-10-04) say the binding is GA but don't state whether the Free plan includes it. Check on the first staging deploy; if refused, delete the `ratelimits` block and the fallback takes over. The free plan fails rather than bills either way.
5. **Snippet data:** the page's Origin (or Referer) host must equal the site's verified domain or its `www.` twin. Unverified sites are refused (401). Data is labelled `snippet` (client-reported).
6. **Visitor hash:** `SHA-256(salt | site | IP | UA)`, first 16 hex characters. The salt is random per UTC day, kept in KV and expires after 48 hours: about one KV write per day. Two locations racing at midnight may briefly use different salts, which can only split a count, never link days.
7. **Nothing personal in Analytics Engine:** path without query or fragment, no IP, referrer host only (own-site referrers dropped), country and ASN from Cloudflare.
8. **Bot classes** (`packages/detections`): UA lists plus snippet signals (webdriver, zero screen) and a hosting-ASN list. Search engines stay `search_engine_claimed` until reverse/forward DNS verification (Step 2 or M3).
9. **Server events of every type are counted in Analytics Engine.** Auth and admin events become D1 `security_events` only when the detection engine lands (M3); until then they are counted, not lost.

## Analytics Engine "traffic" layout

| Field   | Meaning                                   |
| ------- | ----------------------------------------- |
| index1  | site id (from the authenticated key only) |
| blob1   | source: `snippet`, `sdk`                  |
| blob2   | kind: `pageview` or the server event type |
| blob3   | path, no query, max 256 bytes             |
| blob4–5 | country, ASN                              |
| blob6   | bot class                                 |
| blob7   | device class                              |
| blob8   | status class (`4xx`)                      |
| blob9   | daily visitor hash (snippet only)         |
| blob10  | referrer host                             |
| blob11  | HTTP method                               |
| double1 | count (1)                                 |
| double2 | duration ms                               |
| double3 | bytes                                     |
| double4 | status                                    |

## Measured

- A full 100-event batch (verify HMAC, parse, validate, build points): **0.68 ms median CPU** in Node (`scripts/ingest-cpu.test.ts`), against a 10 ms limit.
- Snippet: **586 bytes gzipped** against a 5 KB budget (checked in tests and CI).
