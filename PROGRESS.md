# PROGRESS

Agent-maintained milestone log. See SPEC.md Section 17.

## Status

| Milestone | State | Notes |
|---|---|---|
| Setup | Done (2026-10-03) | Repo created, SPEC.md saved, git initialised |
| M0 | Blocked | SPEC.md Section 15 milestone table not yet supplied |

## Working values

- `{{PRODUCT_NAME}}`: not chosen. Repo codename `soc-platform`.
- `{{DOMAIN}}`: not chosen. Beta on `*.pages.dev`.
- `{{OWNER_EMAIL}}`: not set.

## Open issues (raised before M0)

1. **Section 15 empty.** Only figure caption survived ("7 milestones, 2 gates, 3 phases"). Owner to paste milestone list.
2. **MenuBangla on Vercel Hobby** (frontend + API) with MongoDB Atlas M0. Conflicts with Section 3.2 (no commercial use on Vercel Hobby). Stack is Node, so connector set = edge connector + snippet + Node SDK. DNS record currently "DNS only"; edge connector needs a proxied (orange cloud) record, and proxying Cloudflare in front of Vercel is discouraged by Vercel. Decide: migrate MenuBangla to Cloudflare Pages/Workers, or accept and document.
3. **LetsGoTürkiye** planned on Vercel + Supabase. Same Vercel Hobby issue once payments go live; Supabase free pauses on inactivity.
4. **10 ms CPU limit.** HMAC verify + Zod + multi-decode regex signatures on a 100-event batch may exceed it. Add CPU budget benchmark in first ingest milestone.
5. **Global write budget guard** must use a Durable Object counter, not KV (KV free tier: 1,000 writes/day).

## Deviations

None yet.
