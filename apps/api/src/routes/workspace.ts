import { Hono } from "hono";
import { desc, gte } from "drizzle-orm";
import { z } from "zod";
import { schema } from "@soc/db";
import { describeTarget, openChannel } from "@soc/notify";
import type { AppContext, AppEnv } from "../context.ts";
import { audit } from "../lib/audit.ts";
import { validate } from "../lib/validate.ts";
import { requireRole, strongFactor } from "../middleware/session.ts";
import { checkLimits } from "../rate-limiter.ts";
import { REAUTH_WINDOW_MS } from "./auth.ts";

const DAY_MS = 86_400_000;
const EXPORT_EVENTS = 10_000;

const settingsBody = z
  .object({
    name: z.string().trim().min(1).max(80).optional(),
    weeklyReport: z.boolean().optional(),
  })
  .strict();
const deleteBody = z.object({ confirm: z.string().max(80) }).strict();

/**
 * Destructive actions need a fresh proof: a second factor (or, for people
 * without one, a sign-in) in the last 15 minutes.
 */
export async function recentlyAuthenticated(c: AppContext): Promise<boolean> {
  const { session } = c.var.session;
  const at = (await strongFactor(c)) ? session.mfaVerifiedAt : session.createdAt;
  return Boolean(at) && Date.now() - new Date(at ?? 0).getTime() <= REAUTH_WINDOW_MS;
}

export const reauthRequired = (c: AppContext) =>
  c.json(
    {
      error:
        "For safety, this needs a fresh sign-in. Sign out, sign back in, and try again within 15 minutes.",
      code: "reauth_required",
    },
    403,
  );

/** Everything the workspace holds, minus secrets: no key hashes, tokens or channel settings. */
async function exportWorkspace(c: AppContext) {
  const scope = c.var.org.scope;
  const org = await c.var.db.organizations.get(c.var.org.id);
  const [members, sites, channels, incidents, events, lists, rules, scans, uptime, rollups, audit] =
    await Promise.all([
      scope.select(schema.memberships, { limit: 1000 }),
      scope.select(schema.sites, { limit: 1000 }),
      scope.select(schema.notificationChannels, { limit: 1000 }),
      scope.select(schema.incidents, { orderBy: desc(schema.incidents.lastSeen), limit: 1000 }),
      scope.select(schema.securityEvents, {
        where: gte(schema.securityEvents.ts, Date.now() - 14 * DAY_MS),
        limit: EXPORT_EVENTS,
      }),
      scope.select(schema.lists, { limit: 1000 }),
      scope.select(schema.ruleOverrides, { limit: 1000 }),
      scope.select(schema.scanResults, { orderBy: desc(schema.scanResults.ts), limit: 1000 }),
      scope.select(schema.uptimeChanges, { orderBy: desc(schema.uptimeChanges.ts), limit: 1000 }),
      scope.select(schema.rollupsHourly, { orderBy: desc(schema.rollupsHourly.hour), limit: 1000 }),
      scope.select(schema.auditLog, { orderBy: desc(schema.auditLog.ts), limit: 1000 }),
    ]);
  const emails = await c.var.db.users.emailsFor(members.map((m) => m.userId));
  return {
    exportedAt: new Date().toISOString(),
    workspace: {
      id: c.var.org.id,
      name: org?.name,
      createdAt: org?.createdAt,
      weeklyReport: org?.weeklyReport,
    },
    members: members.map((m) => ({
      email: emails.get(m.userId) ?? "",
      role: m.role,
      joinedAt: m.createdAt,
    })),
    sites: sites.map((s) => ({
      id: s.id,
      domain: s.domainDisplay,
      publicKey: s.publicKey,
      verifiedAt: s.verifiedAt,
      timezone: s.timezone,
      createdAt: s.createdAt,
    })),
    channels: await Promise.all(
      channels.map(async (ch) => ({
        type: ch.type,
        name: ch.name,
        target: await openChannel(c.var.config.ENCRYPTION_KEY, ch)
          .then(describeTarget)
          .catch(() => "unreadable"),
        verified: ch.verifiedAt !== null,
      })),
    ),
    incidents,
    securityEvents: events,
    lists,
    ruleOverrides: rules,
    scans,
    uptimeChanges: uptime,
    hourlyRollups: rollups,
    auditLog: audit,
  };
}

/** Workspace settings, data export and deletion (SPEC §10, §12). */
export const workspaceRoutes = new Hono<AppEnv>()
  .patch("/", requireRole("admin"), validate("json", settingsBody), async (c) => {
    const body = c.req.valid("json");
    await c.var.db.organizations.update(c.var.org.id, body);
    await audit(c, "org.update", c.var.org.id);
    const org = await c.var.db.organizations.get(c.var.org.id);
    return c.json({ org: { id: c.var.org.id, name: org?.name, weeklyReport: org?.weeklyReport } });
  })
  .get("/export", requireRole("owner"), async (c) => {
    const limited = await checkLimits(c.env.RATE_LIMITER, [
      { key: `export:org:${c.var.org.id}`, limit: 5, windowMs: DAY_MS },
    ]);
    if (!limited.ok) return c.json({ error: "Up to 5 exports a day", code: "rate_limited" }, 429);
    const data = await exportWorkspace(c);
    await audit(c, "org.export", c.var.org.id);
    c.header(
      "content-disposition",
      `attachment; filename="workspace-${c.var.org.id.slice(0, 8)}.json"`,
    );
    c.header("cache-control", "no-store");
    return c.json(data);
  })
  .delete("/", requireRole("owner"), validate("json", deleteBody), async (c) => {
    const org = await c.var.db.organizations.get(c.var.org.id);
    if (c.req.valid("json").confirm.trim() !== org?.name) {
      return c.json(
        { error: "Type the workspace's name exactly to confirm", code: "confirm" },
        400,
      );
    }
    if (!(await recentlyAuthenticated(c))) return reauthRequired(c);
    // The audit row goes with the workspace; the deletion itself is logged by id.
    await audit(c, "org.delete", c.var.org.id);
    await c.var.db.organizations.markDeleted(c.var.org.id, Date.now());
    return c.body(null, 204);
  });
