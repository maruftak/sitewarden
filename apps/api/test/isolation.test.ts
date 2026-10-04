/**
 * Route-level tenant isolation (SPEC §7, §16). Enumerates every org route
 * from Hono's own registry, so a new route is covered automatically. User B
 * (owner of org B) attacks org A's ids through every route and method.
 */
import { beforeAll, describe, expect, test } from "vitest";
import app from "../src/index.ts";
import { call, installFakeNet, me, owner, sqlAll } from "./harness.ts";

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
      "GET /api/orgs/:orgId/channels",
      "POST /api/orgs/:orgId/channels/:channelId/verify",
      "PATCH /api/orgs/:orgId/channels/:channelId",
      "DELETE /api/orgs/:orgId/channels/:channelId",
      "GET /api/orgs/:orgId/members",
      "PATCH /api/orgs/:orgId/members/:userId",
      "DELETE /api/orgs/:orgId/members/:userId",
      "POST /api/orgs/:orgId/invitations",
      "DELETE /api/orgs/:orgId/invitations/:invitationId",
      "GET /api/orgs/:orgId/sites/:siteId/incidents/:incidentId/iocs",
    ]),
  );
});

describe("cross-tenant access", () => {
  let a: Awaited<ReturnType<typeof owner>>;
  let b: Awaited<ReturnType<typeof owner>>;
  let aSite: { id: string };
  let aChannel: { id: string };
  let aUserId: string;
  let aInvitationId: string;
  const fill = (path: string, orgId: string) =>
    path
      .replace(":orgId", orgId)
      .replace(":siteId", aSite.id)
      .replace(":channelId", aChannel.id)
      .replace(":userId", aUserId)
      .replace(":invitationId", aInvitationId);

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
    const channel = await call(`/api/orgs/${a.orgId}/channels`, {
      jar: a.jar,
      csrf: a.csrf,
      body: { type: "email", config: { to: "a-alerts@example.com" } },
    });
    ({ channel: aChannel } = (await channel.json()) as { channel: { id: string } });
    aUserId = (await me(a.jar)).user.id;
    await call(`/api/orgs/${a.orgId}/invitations`, {
      jar: a.jar,
      csrf: a.csrf,
      body: { email: "a-teammate@example.com", role: "viewer" },
    });
    const [inv] = await sqlAll<{ id: string }>(
      "SELECT id FROM invitations WHERE org_id = ?",
      a.orgId,
    );
    aInvitationId = inv?.id ?? "";
  });

  test.each(ORG_ROUTES.map((r) => [r.method, r.path] as const))(
    "%s %s with org A's id",
    async (method, path) => {
      const url = fill(path, a.orgId);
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
    const url = fill(path, b.orgId);
    const res = await call(url, {
      method,
      jar: b.jar,
      csrf: b.csrf,
      body: method === "GET" || method === "DELETE" ? undefined : (BODIES[path] ?? {}),
    });
    expect(res.status).toBe(404);
  });

  test.each(
    ORG_ROUTES.filter((r) => r.path.includes(":channelId")).map((r) => [r.method, r.path] as const),
  )("%s %s with org A's channel under org B", async (method, path) => {
    const res = await call(fill(path, b.orgId), {
      method,
      jar: b.jar,
      csrf: b.csrf,
      body:
        method === "GET" || method === "DELETE"
          ? undefined
          : (BODIES[path] ?? (path.endsWith("/verify") ? { code: "123456" } : {})),
    });
    expect(res.status).toBe(404);
  });

  test.each(
    ORG_ROUTES.filter((r) => /:userId|:invitationId/.test(r.path)).map(
      (r) => [r.method, r.path] as const,
    ),
  )("%s %s with org A's member or invitation under org B", async (method, path) => {
    const res = await call(fill(path, b.orgId), {
      method,
      jar: b.jar,
      csrf: b.csrf,
      body: method === "DELETE" ? undefined : { role: "owner" },
    });
    expect(res.status).toBe(404);
  });

  test("org A's site and channel are untouched after the attacks", async () => {
    const res = await call(`/api/orgs/${a.orgId}/sites/${aSite.id}`, { jar: a.jar });
    expect(res.status).toBe(200);
    const list = await call(`/api/orgs/${a.orgId}/channels`, { jar: a.jar });
    const { channels } = (await list.json()) as { channels: { id: string; name: string }[] };
    expect(channels).toEqual([expect.objectContaining({ id: aChannel.id, name: "" })]);
    const team = await call(`/api/orgs/${a.orgId}/members`, { jar: a.jar });
    const { members } = (await team.json()) as { members: { role: string }[] };
    expect(members.map((m) => m.role)).toEqual(["owner"]);
    const invites = await call(`/api/orgs/${a.orgId}/invitations`, { jar: a.jar });
    expect(((await invites.json()) as { invitations: unknown[] }).invitations).toHaveLength(1);
  });
});
