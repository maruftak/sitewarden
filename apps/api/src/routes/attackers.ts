import { Hono } from "hono";
import { and, desc, eq, gte, inArray } from "drizzle-orm";
import { z } from "zod";
import { schema } from "@soc/db";
import type { AppEnv } from "../context.ts";
import { incidentDto } from "../lib/incidents.ts";
import { validate } from "../lib/validate.ts";

const ipParam = z.object({
  ip: z
    .string()
    .min(2)
    .max(45)
    .regex(/^[0-9a-f:.]+$/i, "Not an IP address"),
});
const WINDOW_MS = 14 * 86_400_000;

/**
 * Everything one address did across this org's sites (SPEC §10 "Attacker
 * profile"). Platform reputation adds only a count of other sites, never which.
 */
export const attackerRoutes = new Hono<AppEnv>().get(
  "/:ip",
  validate("param", ipParam),
  async (c) => {
    const ip = c.req.valid("param").ip.toLowerCase();
    const scope = c.var.org.scope;
    const sites = await scope.select(schema.sites, { limit: 1000 });
    const siteIds = sites.map((s) => s.id);
    const domain = new Map(sites.map((s) => [s.id, s.domainDisplay]));
    const t = schema.securityEvents;
    const [events, incidents, reputation] = await Promise.all([
      siteIds.length
        ? scope.select(t, {
            where: and(inArray(t.siteId, siteIds), gte(t.ts, Date.now() - WINDOW_MS), eq(t.ip, ip)),
            orderBy: desc(t.ts),
            limit: 200,
          })
        : Promise.resolve([]),
      scope.select(schema.incidents, {
        where: eq(schema.incidents.attackerKey, ip),
        orderBy: desc(schema.incidents.lastSeen),
        limit: 50,
      }),
      c.var.db.ipReputation.get(ip),
    ]);
    const first = events.at(-1);
    return c.json({
      ip,
      country: events[0]?.country ?? null,
      asn: events[0]?.asn ?? null,
      firstSeen: first?.ts ?? null,
      lastSeen: events[0]?.ts ?? null,
      sites: [...new Set(events.map((e) => e.siteId))].map((id) => ({
        id,
        domain: domain.get(id),
      })),
      techniques: [...new Set(events.flatMap((e) => e.ruleIds))].sort(),
      incidents: incidents.map((i) => incidentDto(i, domain.get(i.siteId))),
      events: events.map((e) => ({
        id: e.id,
        siteId: e.siteId,
        domain: domain.get(e.siteId),
        ts: e.ts,
        type: e.type,
        method: e.method,
        path: e.path,
        query: e.queryRedacted,
        status: e.status,
        userAgent: e.userAgent,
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
  },
);
