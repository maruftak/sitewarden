import { Hono } from "hono";
import { and, desc, eq, gte, inArray, lte, or, sql } from "drizzle-orm";
import { z } from "zod";
import { schema } from "@soc/db";
import { idSchema, INCIDENT_STATUSES, newId } from "@soc/shared";
import type { AppContext, AppEnv } from "../context.ts";
import { audit } from "../lib/audit.ts";
import { incidentDto } from "../lib/incidents.ts";
import { indicatorsCsv, indicatorsFrom } from "../lib/iocs.ts";
import { validate } from "../lib/validate.ts";
import { requireRole } from "../middleware/session.ts";
import { requireSite } from "../middleware/site.ts";

const ACTIVE = ["open", "acknowledged"] as const;
const listQuery = z.object({
  status: z.enum(["active", "all", ...INCIDENT_STATUSES]).default("active"),
  limit: z.coerce.number().int().min(1).max(200).default(50),
});
const incidentParam = z.object({ incidentId: idSchema });
const statusBody = z.object({ status: z.enum(["open", "acknowledged", "resolved"]) }).strict();
const falsePositiveBody = z.object({ allowlist: z.boolean().default(false) }).strict();
const exportQuery = z.object({ format: z.enum(["csv", "json"]).default("csv") });
const EVENTS_PER_INCIDENT = 200;
const WINDOW_PAD_MS = 30 * 60_000;

function statusFilter(status: z.infer<typeof listQuery>["status"]) {
  if (status === "all") return undefined;
  if (status === "active") return inArray(schema.incidents.status, [...ACTIVE]);
  return eq(schema.incidents.status, status);
}

const byRisk = sql`${schema.incidents.riskScore} desc, ${schema.incidents.lastSeen} desc`;

/** An incident and its events, newest first. Uses the (org, site, ts) key. */
async function incidentWithEvents(c: AppContext, incidentId: string) {
  const scope = await c.var.org.scope.forSite(c.var.site.id);
  const inc = await scope.first(schema.incidents, eq(schema.incidents.id, incidentId));
  if (!inc) return null;
  const t = schema.securityEvents;
  // Only this incident's time window is read.
  const events = await scope.select(t, {
    where: and(
      gte(t.ts, inc.firstSeen - WINDOW_PAD_MS),
      lte(t.ts, inc.lastSeen),
      or(eq(t.incidentId, inc.id), eq(t.ip, inc.attackerKey)),
    ),
    orderBy: desc(t.ts),
    limit: EVENTS_PER_INCIDENT,
  });
  return { inc, events };
}

/** The org's queue across all its sites, highest risk first (SPEC §10). */
export const orgIncidentRoutes = new Hono<AppEnv>().get(
  "/",
  validate("query", listQuery),
  async (c) => {
    const { status, limit } = c.req.valid("query");
    const [rows, sites] = await Promise.all([
      c.var.org.scope.select(schema.incidents, {
        where: statusFilter(status),
        orderBy: byRisk,
        limit,
      }),
      c.var.org.scope.select(schema.sites, { limit: 1000 }),
    ]);
    const domain = new Map(sites.map((s) => [s.id, s.domainDisplay]));
    return c.json({ incidents: rows.map((r) => incidentDto(r, domain.get(r.siteId))) });
  },
);

/** One site's incidents, detail, and analyst actions. */
export const siteIncidentRoutes = new Hono<AppEnv>()
  .use("*", requireSite)
  .get("/", validate("query", listQuery), async (c) => {
    const { status, limit } = c.req.valid("query");
    const scope = await c.var.org.scope.forSite(c.var.site.id);
    const rows = await scope.select(schema.incidents, {
      where: statusFilter(status),
      orderBy: byRisk,
      limit,
    });
    return c.json({ incidents: rows.map((r) => incidentDto(r, c.var.site.domainDisplay)) });
  })
  .get("/:incidentId", validate("param", incidentParam), async (c) => {
    const found = await incidentWithEvents(c, c.req.valid("param").incidentId);
    if (!found) return c.json({ error: "Not found" }, 404);
    const { inc, events } = found;
    const reputation = /^[0-9a-f:.]+$/i.test(inc.attackerKey)
      ? await c.var.db.ipReputation.get(inc.attackerKey)
      : null;
    return c.json({
      incident: incidentDto(inc, c.var.site.domainDisplay),
      events: events.map((e) => ({
        id: e.id,
        ts: e.ts,
        source: e.source,
        type: e.type,
        severity: e.severity,
        ip: e.ip,
        country: e.country,
        asn: e.asn,
        userAgent: e.userAgent,
        method: e.method,
        path: e.path,
        query: e.queryRedacted,
        status: e.status,
        identifierHint: e.identifierHint,
        ruleIds: e.ruleIds,
      })),
      reputation: reputation
        ? {
            score: reputation.score,
            otherSites: Math.max(0, reputation.seenOnSitesCount - 1),
            categories: reputation.categories,
          }
        : null,
    });
  })
  .get(
    "/:incidentId/iocs",
    validate("param", incidentParam),
    validate("query", exportQuery),
    async (c) => {
      const found = await incidentWithEvents(c, c.req.valid("param").incidentId);
      if (!found) return c.json({ error: "Not found" }, 404);
      const { inc, events } = found;
      const indicators = indicatorsFrom(events);
      await audit(c, "incident.export", inc.id);
      const { format } = c.req.valid("query");
      const name = `incident-${inc.id.slice(0, 8)}-iocs.${format}`;
      c.header("content-disposition", `attachment; filename="${name}"`);
      c.header("cache-control", "no-store");
      if (format === "json") {
        return c.json({
          incident: {
            id: inc.id,
            title: inc.title,
            severity: inc.severity,
            riskScore: inc.riskScore,
            firstSeen: inc.firstSeen,
            lastSeen: inc.lastSeen,
            techniques: inc.techniques,
            site: c.var.site.domainDisplay,
          },
          indicators,
        });
      }
      return c.body(indicatorsCsv(inc.id, indicators), 200, {
        "content-type": "text/csv; charset=utf-8",
      });
    },
  )
  .post(
    "/:incidentId/status",
    requireRole("analyst"),
    validate("param", incidentParam),
    validate("json", statusBody),
    async (c) => {
      const scope = await c.var.org.scope.forSite(c.var.site.id);
      const { incidentId } = c.req.valid("param");
      const { status } = c.req.valid("json");
      const changed = await scope.update(
        schema.incidents,
        { status },
        eq(schema.incidents.id, incidentId),
      );
      if (!changed) return c.json({ error: "Not found" }, 404);
      await audit(c, `incident.${status}`, incidentId);
      return c.json({ status });
    },
  )
  .post(
    "/:incidentId/false-positive",
    requireRole("analyst"),
    validate("param", incidentParam),
    validate("json", falsePositiveBody),
    async (c) => {
      const scope = await c.var.org.scope.forSite(c.var.site.id);
      const { incidentId } = c.req.valid("param");
      const { allowlist } = c.req.valid("json");
      const inc = await scope.first(schema.incidents, eq(schema.incidents.id, incidentId));
      if (!inc) return c.json({ error: "Not found" }, 404);
      const canAllow = c.var.org.role === "owner" || c.var.org.role === "admin";
      if (allowlist && !canAllow) {
        return c.json(
          { error: "Only owners and admins can add to the allowlist", code: "forbidden" },
          403,
        );
      }
      await scope.update(
        schema.incidents,
        { status: "false_positive" },
        eq(schema.incidents.id, incidentId),
      );
      const ip = /^[0-9a-f:.]+$/i.test(inc.attackerKey) ? inc.attackerKey : null;
      if (allowlist && ip) {
        await scope.insert(schema.lists, {
          id: newId(),
          kind: "allow",
          match: "ip",
          value: ip,
          reason: `Marked "not an attack" on incident ${incidentId.slice(0, 8)}`,
        });
        await audit(c, "list.allow.add", ip);
      }
      await audit(c, "incident.false_positive", incidentId);
      return c.json({ status: "false_positive", allowlisted: Boolean(allowlist && ip) });
    },
  );
