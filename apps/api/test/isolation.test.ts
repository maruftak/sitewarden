/**
 * Route-level tenant isolation (SPEC §7, §16). Enumerates every org route
 * from Hono's own registry, so a new route is covered automatically. User B
 * (owner of org B) attacks org A's ids through every route and method.
 */
import { beforeAll, describe, expect, test } from "vitest";
import app from "../src/index.ts";
import { call, installFakeNet, owner } from "./harness.ts";

const ORG_ROUTES = [
  ...new Map(
    app.routes
      .filter((r) => r.path.startsWith("/api/orgs/:orgId") && r.method !== "ALL")
      .map((r) => [`${r.method} ${r.path}`, r]),
  ).values(),
];

const BODIES: Record<string, unknown> = {
  "/api/orgs/:orgId/sites": { domain: "isolation.example.com" },
  "/api/orgs/:orgId/sites/:siteId/verify": { method: "dns" },
};

test("registry exposes the org routes we expect to guard", () => {
  const keys = ORG_ROUTES.map((r) => `${r.method} ${r.path}`);
  expect(keys).toEqual(
    expect.arrayContaining([
      "GET /api/orgs/:orgId",
      "GET /api/orgs/:orgId/audit",
      "GET /api/orgs/:orgId/sites",
      "POST /api/orgs/:orgId/sites",
      "GET /api/orgs/:orgId/sites/:siteId",
      "POST /api/orgs/:orgId/sites/:siteId/verify",
      "POST /api/orgs/:orgId/sites/:siteId/rotate-secret",
      "DELETE /api/orgs/:orgId/sites/:siteId",
    ]),
  );
});

describe("cross-tenant access", () => {
  let a: Awaited<ReturnType<typeof owner>>;
  let b: Awaited<ReturnType<typeof owner>>;
  let aSite: { id: string };

  beforeAll(async () => {
    installFakeNet();
    a = await owner("Org A");
    b = await owner("Org B");
    const created = await call(`/api/orgs/${a.orgId}/sites`, {
      jar: a.jar,
      csrf: a.csrf,
      body: { domain: "a-site.example.com" },
    });
    ({ site: aSite } = (await created.json()) as { site: { id: string } });
  });

  test.each(ORG_ROUTES.map((r) => [r.method, r.path] as const))(
    "%s %s with org A's id",
    async (method, path) => {
      const url = path.replace(":orgId", a.orgId).replace(":siteId", aSite.id);
      const res = await call(url, {
        method,
        jar: b.jar,
        csrf: b.csrf,
        body: method === "GET" || method === "DELETE" ? undefined : (BODIES[path] ?? {}),
      });
      expect(res.status).toBe(404);
    },
  );

  test.each(
    ORG_ROUTES.filter((r) => r.path.includes(":siteId")).map((r) => [r.method, r.path] as const),
  )("%s %s with org A's site under org B", async (method, path) => {
    const url = path.replace(":orgId", b.orgId).replace(":siteId", aSite.id);
    const res = await call(url, {
      method,
      jar: b.jar,
      csrf: b.csrf,
      body: method === "GET" || method === "DELETE" ? undefined : (BODIES[path] ?? {}),
    });
    expect(res.status).toBe(404);
  });

  test("org A's site is untouched after the attacks", async () => {
    const res = await call(`/api/orgs/${a.orgId}/sites/${aSite.id}`, { jar: a.jar });
    expect(res.status).toBe(200);
  });
});
