/**
 * Tenant isolation suite (SPEC §7, §16). Two orgs, every tenant table, every
 * operation. Any cross-tenant read or write fails CI.
 */
import { env } from "cloudflare:test";
import { eq, getTableName } from "drizzle-orm";
import { beforeEach, describe, expect, test } from "vitest";
import { newId } from "@soc/shared";
import { createDb, NotFoundError, ScopeError, type Database, type OrgScope } from "../src/index.ts";
import { ORG_TABLES, sites } from "../src/schema.ts";
import type { OrgTable, SiteTable } from "../src/scoped.ts";
import { fixtureFor, isSiteTable, type OrgTableName } from "./fixtures.ts";

interface Tenant {
  orgId: string;
  siteId: string;
  scope: OrgScope;
}

let db: Database;
let a: Tenant;
let b: Tenant;

async function makeTenant(name: string): Promise<Tenant> {
  const orgId = await db.organizations.create(name, newId());
  const scope = db.forOrg(orgId);
  const site = fixtureFor("sites").row;
  await scope.insert(sites, site as never);
  return { orgId, siteId: site.id as string, scope };
}

/** Insert a row through the tenant's proper scope. */
async function seed(t: Tenant, name: OrgTableName, row: Record<string, unknown>): Promise<void> {
  const table = ORG_TABLES[name];
  if (isSiteTable(name)) {
    const siteScope = await t.scope.forSite(t.siteId);
    await siteScope.insert(table as SiteTable, row as never);
  } else {
    await t.scope.insert(table as OrgTable, row as never);
  }
}

/** Every row in the table, bypassing scope, for assertions only. */
async function allRows(name: OrgTableName): Promise<{ orgId: string }[]> {
  const { results } = await env.DB.prepare(
    `SELECT org_id AS orgId FROM ${getTableName(ORG_TABLES[name])}`,
  ).all<{ orgId: string }>();
  return results;
}

beforeEach(async () => {
  db = createDb(env);
  a = await makeTenant("Org A");
  b = await makeTenant("Org B");
});

const tableNames = Object.keys(ORG_TABLES) as OrgTableName[];

test("every tenant table has an isolation fixture", () => {
  for (const name of tableNames) expect(() => fixtureFor(name)).not.toThrow();
});

describe.each(tableNames)("%s", (name) => {
  const table = ORG_TABLES[name] as OrgTable;

  beforeEach(async () => {
    await seed(a, name, fixtureFor(name).row);
    await seed(b, name, fixtureFor(name).row);
  });

  test("select never returns another org's rows", async () => {
    const rows = (await a.scope.select(table, { limit: 1000 })) as { orgId: string }[];
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.every((r) => r.orgId === a.orgId)).toBe(true);
  });

  test("count only counts own rows", async () => {
    const own = (await allRows(name)).filter((r) => r.orgId === a.orgId).length;
    expect(await a.scope.count(table)).toBe(own);
  });

  test("unfiltered update cannot touch another org", async () => {
    const before = await b.scope.select(table, { limit: 1000 });
    await a.scope.update(table, fixtureFor(name).patch as never);
    expect(await b.scope.select(table, { limit: 1000 })).toEqual(before);
  });

  test("update cannot move a row to another org", async () => {
    await a.scope.update(table, { orgId: b.orgId, siteId: b.siteId } as never);
    const rows = await allRows(name);
    expect(rows.filter((r) => r.orgId === b.orgId).length).toBe(await b.scope.count(table));
    expect(await a.scope.count(table)).toBeGreaterThan(0);
  });

  test("unfiltered delete cannot touch another org", async () => {
    const before = await b.scope.count(table);
    await a.scope.delete(table);
    expect(await a.scope.count(table)).toBe(0);
    expect(await b.scope.count(table)).toBe(before);
  });

  test("insert ignores a smuggled org_id", async () => {
    const row = { ...fixtureFor(name).row, orgId: b.orgId, siteId: b.siteId };
    await a.scope.delete(table); // clear own row so composite keys cannot collide
    const bBefore = await b.scope.count(table);
    await seed(a, name, row);
    expect(await b.scope.count(table)).toBe(bBefore);
  });
});

describe("site scopes", () => {
  test("forSite rejects a site owned by another org", async () => {
    await expect(a.scope.forSite(b.siteId)).rejects.toBeInstanceOf(NotFoundError);
  });

  test("forSite rejects an unknown site", async () => {
    await expect(a.scope.forSite(newId())).rejects.toBeInstanceOf(NotFoundError);
  });

  test("site scope only sees its own site within the org", async () => {
    const second = fixtureFor("sites").row;
    await a.scope.insert(sites, second as never);
    const s1 = await a.scope.forSite(a.siteId);
    const s2 = await a.scope.forSite(second.id as string);
    const lists = ORG_TABLES.lists as SiteTable;
    await s1.insert(lists, fixtureFor("lists").row as never);
    expect(await s1.count(lists)).toBe(1);
    expect(await s2.count(lists)).toBe(0);
  });
});

describe("scope guards", () => {
  test.each(["", "1", "' OR 1=1 --", "not-a-uuid"])("rejects org id %j", (bad) => {
    expect(() => db.forOrg(bad)).toThrow(ScopeError);
  });

  test("rejects malformed site id", async () => {
    await expect(a.scope.forSite("x")).rejects.toBeInstanceOf(ScopeError);
  });

  test("limit is clamped and validated", async () => {
    await expect(a.scope.select(sites, { limit: 0 })).rejects.toBeInstanceOf(ScopeError);
    const rows = await a.scope.select(sites, { limit: 1_000_000 });
    expect(rows.length).toBeLessThanOrEqual(1000);
  });

  test("caller conditions are ANDed, never ORed, with the scope", async () => {
    const rows = await a.scope.select(sites, { where: eq(sites.id, b.siteId) });
    expect(rows).toEqual([]);
  });

  test("organizations.get validates id", async () => {
    await expect(db.organizations.get("bad")).rejects.toBeInstanceOf(ScopeError);
    expect((await db.organizations.get(a.orgId))?.name).toBe("Org A");
  });
});

test("a caller's OR cannot widen the scope", async () => {
  const { or } = await import("drizzle-orm");
  const rows = await a.scope.select(sites, {
    where: or(eq(sites.id, b.siteId), eq(sites.id, b.siteId)),
  });
  expect(rows).toEqual([]);
  const all = await a.scope.select(sites, {
    where: or(eq(sites.orgId, b.orgId), eq(sites.orgId, a.orgId)),
  });
  expect(all.every((r) => r.orgId === a.orgId)).toBe(true);
});
