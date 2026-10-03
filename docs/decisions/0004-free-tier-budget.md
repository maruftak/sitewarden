# 0004 — Free-tier budget needs four ingest design changes

- Status: accepted (2026-10-03); implemented in M2/M5
- Context: `pnpm budget` models 100 sites (70 × 100, 25 × 500, 5 × 3,000 pageviews/day; 60% snippet only, 30% edge, 10% SDK). Taking SPEC §6 and §8 literally gives:

  | Metric                      | Spec as written | Planned design |
  | --------------------------- | --------------- | -------------- |
  | Worker requests/day         | 114.5% (over)   | 47.3%          |
  | Analytics Engine points/day | 104.7% (over)   | 56.5%          |
  | Durable Object requests/day | 76.7%           | 43.9%          |
  | D1 rows written/day         | 42.8%           | 42.8%          |

- Decision (required to stay under the 60% target):
  1. **Serve `s.js` from Pages static assets** (unlimited, free), not from the ingest Worker. Every Worker invocation counts, even for cached files.
  2. **Edge connector buffers in the customer's own Durable Object** and flushes to `/v1/events` at most every 5 minutes, sending security-relevant events immediately (rate-capped).
  3. **Edge connector absorbs snippet beacons** on edge-connected sites (snippet posts to a first-party path the connector handles), so those beacons cost the platform nothing.
  4. **Edge connector pre-aggregates normal traffic** into buckets (path, country, bot class, status class, count) before sending; modelled at 40% of raw AE points. **Uptime AE points are 15-minute aggregates**, not one per check.
- Also noted:
  - TEXT primary keys create a SQLite autoindex, so each `security_events` insert costs about 3 D1 row writes. Modelled.
  - Customers' edge connector routes must be set to **fail open**, so a customer's own free-plan limit never takes their site down.
  - Analytics Engine stays the tightest metric (56.5%). Snippet beacons on snippet-only sites dominate it. Re-measure at Gate A with real traffic.
