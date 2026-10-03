# 0002 — Scoped data layer is the only path to D1

- Status: accepted (2026-10-03)
- Context: D1 has no row-level security (SPEC §7).
- Decision:
  - Apps pass their whole `env` to `createDb()`; only `packages/db` reads `env.DB` or imports `drizzle-orm/d1` / `drizzle-orm/sqlite-core`. ESLint enforces this (tested in `scripts/eslint-rules.test.ts`).
  - `db.forOrg(orgId)` ANDs `org_id = ?` onto every select/count/update/delete, each condition parenthesised so a caller's `OR` cannot escape. Inserts overwrite `org_id`; updates strip `org_id`/`site_id`.
  - `forOrg().forSite(siteId)` is async and proves the site belongs to the org before returning a scope. `SiteScope` is not exported as a value, so it cannot be constructed directly.
  - Ids are validated as UUIDv7 before use. Selects default to 100 rows, max 1000.
  - Platform tables (`organizations`, `ip_reputation`) have narrow, purpose-built accessors.
- Deviation from SPEC: `uptime_state` gains `org_id` so isolation rule 1 holds for every tenant table.
- Proof: `packages/db/test/isolation.test.ts` runs every operation on every tenant table across two orgs. A table without a fixture fails CI.
