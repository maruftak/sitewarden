# 0006 — Weekly ownership re-check ceiling and how to scale it

- Status: accepted (2026-10-03); no change to behaviour yet
- Context: SPEC §6 re-verifies every site weekly; active scans stop if verification is lost. `apps/jobs` runs `reverifySites` from one hourly cron (`23 * * * *`) and checks `REVERIFY_BATCH = floor(50 / 6) = 8` sites per run, oldest check first.

## Free-plan limits that set the ceiling (checked 2026-10-03)

| Limit (Workers Free)                        | Value         | Source                  |
| ------------------------------------------- | ------------- | ----------------------- |
| Subrequests per invocation                  | 50            | Workers limits page     |
| D1 queries per invocation                   | 50            | D1 limits page          |
| CPU per Cron Trigger invocation             | 10 ms         | Workers limits page     |
| Cron Triggers per account                   | 5             | Workers limits page     |
| Durable Object requests (alarms included)   | 100,000 / day | Durable Objects pricing |
| DO SQLite rows written (`setAlarm` = 1 row) | 100,000 / day | Durable Objects pricing |

A site costs up to about 6 subrequests: DoH A + AAAA, the fetch and its redirects for meta/file checks, plus 1–2 D1 queries for the update and audit entry.

## The ceiling

8 sites/run × 24 runs/day × 7 days = **1,344 sites/week** (about 1,300). Past that, the queue does not fail: it falls behind. Each site is still re-checked oldest-first, just less often than weekly (2,688 verified sites → every two weeks). Nothing is dropped and no limit is exceeded.

Two lesser costs grow with site count:

- `sitesDueForReverify` orders by `verify_checked_at` without an index, so every run reads every verified site row. 10,000 sites × 24 runs = 240K rows read/day, 5% of D1's 5M. Fine until well past 10,000 sites; an index would cost one extra row write per check.
- A resolver outage (our DoH unreachable, non-2xx or garbage) is **deferred**, not counted against the customer: the site is retried about 6 hours later and its failure count is untouched. A DNS answer such as SERVFAIL from the domain's own nameservers still counts. (Fixed 2026-10-03.)

## Options, in order of preference

1. **Cost-weighted batches and batched writes (free, small change).** DNS-verified sites need one DoH TXT lookup, not two address lookups plus HTTP fetches. Budget each run by cost (DNS ≈ 1 subrequest, meta/file ≈ 5) and write all results in one `db.batch` (one query instead of one or two per site). A run of mostly DNS sites then checks about 40 sites instead of 8: roughly **6,700/week** from the same hourly trigger. Onboarding already recommends DNS, so most sites take the cheap path.
2. **Run the same cron more often (free, no extra trigger).** The constraint is per invocation, not per trigger, so `*/15 * * * *` instead of hourly gives 4× the throughput without using another of the account's 5 triggers. With option 1 that is about **27,000/week**. Each extra run costs one Worker invocation; 96/day is noise against 100K. Adding separate triggers is the wrong lever: the account has only 5, and uptime, rollups, retention and digests need them (M5).
3. **Per-site Durable Object alarm (free, best long-term).** M3 already adds one Durable Object per site for detection state. That object can own its own weekly re-check via `setAlarm`: each alarm is its own invocation with its own 50-subrequest budget, load spreads evenly over the week, and there is no central queue or full-table scan. Cost: per site per week 1 alarm request + 1 row written. 10,000 sites ≈ 1,430 requests and rows/day, about 1.4% of each DO limit. Move re-verification here when M3 lands or when option 1+2 passes about 70% of its ceiling, whichever comes first.
4. **Workers Paid (about $5/month).** Raises per-invocation subrequest and D1 query limits (1,000 D1 queries per invocation) and CPU. Breaks the £0 constraint (SPEC §3.1), so only once revenue covers it. Not needed for any realistic beta size given options 1–3.

## Decision

Keep the hourly batch of 8 for now: it covers the beta by a wide margin. Do options 1 and 2 together in M5, when the jobs Worker gains uptime and scans (which also need cost-weighted budgets). Do option 3 when the per-site Durable Object exists. Add a check to the free-tier usage page (SPEC §16) that warns when the oldest `verify_checked_at` is more than 8 days old, which is the first sign the ceiling has been reached.
