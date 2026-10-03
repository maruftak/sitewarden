# PROGRESS

Agent-maintained milestone log. See SPEC.md Section 17.

## Status

| Milestone                   | State                              | Notes              |
| --------------------------- | ---------------------------------- | ------------------ |
| Setup                       | Done (2026-10-03)                  | Repo, SPEC.md, git |
| M0 Foundations              | Done, awaiting review (2026-10-03) | See below          |
| M1 Accounts, orgs and sites | Not started                        |                    |

## Working values

- `{{PRODUCT_NAME}}`: not chosen. Codename `soc-platform`, package scope `@soc/*`, Worker names `soc-*`.
- `{{DOMAIN}}`: not chosen. Beta on `*.pages.dev`.
- `{{OWNER_EMAIL}}`: not set.

## M0 Foundations — done

- pnpm 11 + Turborepo monorepo, TypeScript 5.9 strict (`noUncheckedIndexedAccess`), ESLint 10 flat config, Prettier, Husky pre-commit.
- `packages/shared`: UUIDv7 ids, roles/severities/statuses, free-tier limits and quotas, IDN domain normalisation (Punycode), shared security headers.
- `packages/db`: Drizzle schema for every SPEC §7 table except Better Auth's own (M1), migration `0000_init.sql`, scoped data layer (`createDb`, `forOrg`, `forSite`).
- Tenant isolation suite: 85 tests across 12 tenant tables × select/count/update/delete/insert-smuggle, plus site-scope, OR-escape and id-validation guards.
- ESLint security bans, each proven by a test: raw D1 outside `packages/db`; `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML` and `document.write` everywhere.
- `apps/api` (`/api/health`), `apps/ingest`, `apps/jobs` (cron dispatcher, no jobs yet): Hono Workers with SPEC §12 headers and `noindex`, tested in the Workers runtime.
- `pnpm budget`: free-tier simulation. Planned design under 60% on every metric; the spec taken literally is over. See ADR 0004.
- CI (`.github/workflows/ci.yml`): format, lint, typecheck, test, budget, `pnpm audit --audit-level high`, gitleaks. Actions pinned by SHA.
- ADRs 0001–0004 in `docs/decisions/`.

### Suite results (local, 2026-10-03)

| Suite                          | Result                                               |
| ------------------------------ | ---------------------------------------------------- |
| shared                         | 26 passed                                            |
| db (incl. isolation)           | 85 passed                                            |
| api / ingest / jobs            | 4 + 4 + 4 passed                                     |
| scripts (budget, ESLint rules) | 15 passed                                            |
| lint, typecheck, format        | clean                                                |
| pnpm audit (high)              | clean after overrides (1 moderate remains, dev only) |

### Deviations

- `uptime_state` has `org_id` (ADR 0002).
- Ingest design changes needed for the free tier (ADR 0004).
- Section 15 roadmap drafted by agent (ADR 0003).
- Pinned slightly older eslint (10.11.0) and workers-types (5.20260930.2) to respect pnpm's minimum release-age supply-chain gate instead of bypassing it.
- `pnpm-workspace.yaml` overrides undici (≥7.29.1) and sharp (≥0.35.4) inside Miniflare (dev only) to clear high advisories.

### Known issues

- Coverage thresholds (90% / 95%) not yet wired; add with `@vitest/coverage-istanbul` in M1 when there is app logic to measure. (V8 coverage does not run inside the Workers pool.)
- SQLite text "enums" are not enforced by CHECK constraints; Zod validation at every boundary covers this. Revisit if raw writes ever appear.
- `wrangler.jsonc` D1 `database_id` is a placeholder; create real databases (EU jurisdiction, SPEC §12) before the first staging deploy.
- No remote GitHub repo yet; CI has not run on GitHub.

## Open issues for the owner

1. **MenuBangla on Vercel Hobby** conflicts with SPEC §3.2. Stack is Node, so the connector set is edge connector + snippet + Node SDK. Its DNS record is "DNS only"; the edge connector needs it proxied. Decide before Gate A: move to Cloudflare, or accept and document.
2. **LetsGoTürkiye** planned on Vercel + Supabase: same Vercel issue once payments go live; Supabase free pauses when idle.
3. **10 ms CPU** per request for HMAC + Zod + decoding on 100-event batches: benchmark in M2.
4. **Global write-budget guard** must be a Durable Object counter, not KV (1,000 KV writes/day).

## Next: M1 Accounts, orgs and sites

Better Auth on D1 (magic link, OAuth, passkeys, TOTP), Turnstile, orgs and roles, session/CSRF controls, add and verify site, key issue and rotation, audit log, dashboard shell. Plan will be posted before code.
