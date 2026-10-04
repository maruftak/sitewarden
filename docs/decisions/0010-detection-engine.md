# 0010 — Detection engine, site monitor and incident storage

- Status: accepted (2026-10-04). Milestone M3.

## Decisions

1. **Rules are data** (`packages/detections/src/rules/catalogue.ts`): 30 entries with name, severity, kill-chain stage, MITRE/OWASP mapping, plain-English and expert explanations, fixes and tunable parameters. Matching logic is keyed by id in `signatures.ts` (stateless) and `stateful.ts` (windows, sequences, anomaly).
2. **Decode once, match the decoded form.** Up to three rounds of URL, entity and Unicode decoding, overlong UTF-8 dots and slashes, SQL comments removed, lower case. Newlines survive as `\n` because they separate shell commands.
3. **Fixtures guard false positives.** Every signature rule has positive and negative fixtures; negatives are real-looking traffic (searches with SQL words, "dog & cat", "javascript: the good parts", `/blog/sql-union-select-tutorial`). Writing them changed two patterns: command injection now needs a path or flag argument after `cat`/`ls`, and `/script` and plugin `readme.txt` are no longer "exploits".
4. **Signatures run inline at ingest** (the AE `rules` blob shows attacks in traffic). **Everything else runs in one Durable Object per site** (`SiteMonitor`): one RPC per signed batch, never per beacon. Snippet data is never detected on (client-reported; SPEC §6 says the snippet can't see attacks).
5. **Windows live in memory, bounded** (2,000 entries per key, 20,000 keys). An evicted monitor loses its windows; an active attack keeps it warm. What must survive goes to DO storage: pending events (one write per batch with security events), login history for AUTH-005/006 (only when something changed), hourly totals for RATE-002 (one write an hour).
6. **Incidents:** one per attacker key per site (an IP, `account:<hash>` for brute force from rotating addresses, or `site` for spraying and error spikes), closed to new events after 30 minutes idle. Risk score = highest rule base + modifiers (possible success +30, reputation ≥ 70 +15, Tor/hosting +10, login/admin target +10, seen on 2+ other sites +10). Titles and summaries are generated from the rules' own text and rendered as text only.
7. **Impossible travel uses country centroids with 500 km of slack.** Centroids can be far from where people are (UK and France centroids are 1,100 km apart; London–Paris is 340 km).
8. **`security_events` is `WITHOUT ROWID`**, keyed `(org_id, site_id, ts, id)`. D1 counts index rows and deletes as written rows, so the old layout cost 3 rows per insert and 3 more per retention delete. Now 1 + 1. Incident detail reads only its own time window through that key.
9. **Quota and global guard:** 2,000 stored events per site per day, then a 10% sample with a dashboard flag. Monitors report written rows to a global `BudgetGuard` at most every 10 minutes; past 80% of D1's daily writes it lowers every site's quota and keep-rate to 25% and writes one KV flag the jobs Worker turns into an owner email (M5).
10. **IP reputation counts incidents across sites without recording which** (25 points per incident in a rolling week; INT-001 at 70).
11. **Lists and overrides reach the monitor within 60 s** (it reloads them); no cross-Worker calls.

## Deviations

- Coverage gate in `packages/detections` is 95% for lines, statements and functions, 80% for branches (the gap is `??` defaults on rule parameters).
- AUTH-007 can't know which accounts are admins, so it flags any login from Tor or a hosting network.
- RATE-002 needs server traffic (SDK or connector); snippet-only sites get it from M5's hourly rollups.
- Tor exits come from KV, refreshed by the jobs Worker in M5; until then AUTH-007 sees only hosting networks.
