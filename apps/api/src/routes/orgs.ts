import { Hono } from "hono";
import { desc } from "drizzle-orm";
import { z } from "zod";
import { schema } from "@soc/db";
import type { AppEnv } from "../context.ts";
import { audit } from "../lib/audit.ts";
import { validate } from "../lib/validate.ts";
import { csrf } from "../middleware/security.ts";
import { requireMfa, requireOrg, requireRole, requireSession } from "../middleware/session.ts";
import { checkLimits } from "../rate-limiter.ts";
import { attackerRoutes } from "./attackers.ts";
import { channelRoutes } from "./channels.ts";
import { orgIncidentRoutes } from "./incidents.ts";
import { invitationRoutes, memberRoutes } from "./members.ts";
import { reportRoutes } from "./reports.ts";
import { workspaceRoutes } from "./workspace.ts";
import { siteRoutes } from "./sites.ts";

const createOrgSchema = z.object({ name: z.string().trim().min(1).max(80) }).strict();

const DAY_MS = 86_400_000;
const AUDIT_PAGE = 100;

export const orgRoutes = new Hono<AppEnv>()
  .use("*", requireSession, requireMfa, csrf)
  .post("/", validate("json", createOrgSchema), async (c) => {
    const limited = await checkLimits(c.env.RATE_LIMITER, [
      { key: `org:create:${c.var.session.user.id}`, limit: 10, windowMs: DAY_MS },
    ]);
    if (!limited.ok)
      return c.json({ error: "Too many organisations created today", code: "rate_limited" }, 429);
    const { name } = c.req.valid("json");
    const orgId = await c.var.db.organizations.create(name, c.var.session.user.id);
    c.set("org", { id: orgId, role: "owner", scope: c.var.db.forOrg(orgId) });
    await audit(c, "org.create", orgId);
    return c.json({ org: { id: orgId, name, role: "owner" } }, 201);
  })
  .use("/:orgId/*", requireOrg)
  .use("/:orgId", requireOrg)
  .get("/:orgId", async (c) => {
    const org = await c.var.db.organizations.get(c.var.org.id);
    return c.json({
      org: {
        id: c.var.org.id,
        name: org?.name ?? "",
        role: c.var.org.role,
        weeklyReport: org?.weeklyReport ?? true,
      },
    });
  })
  .get("/:orgId/audit", requireRole("owner"), async (c) => {
    const rows = await c.var.org.scope.select(schema.auditLog, {
      orderBy: desc(schema.auditLog.ts),
      limit: AUDIT_PAGE,
    });
    return c.json({
      entries: rows.map((r) => ({
        id: r.id,
        actorId: r.actorId,
        action: r.action,
        target: r.target,
        ip: r.ip,
        ts: r.ts,
      })),
    });
  })
  .route("/:orgId/sites", siteRoutes)
  .route("/:orgId/incidents", orgIncidentRoutes)
  .route("/:orgId/attackers", attackerRoutes)
  .route("/:orgId/channels", channelRoutes)
  .route("/:orgId/members", memberRoutes)
  .route("/:orgId/invitations", invitationRoutes)
  .route("/:orgId/reports", reportRoutes)
  .route("/:orgId", workspaceRoutes);
