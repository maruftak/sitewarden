/**
 * Cross-tenant work for the jobs Worker only (SPEC §4 retention, §11 digests
 * and reports, §12 account deletion). Functions return ids the caller
 * re-scopes with forOrg()/forSite(), or read and delete by org and site keys
 * taken from the sites table, so no tenant data crosses organisations here.
 *
 * Free-plan Workers may run 50 D1 queries per invocation, so each function
 * uses a fixed, small number of statements: retention deletes one chunk per
 * table for a whole slice of sites, keyed on (org_id, site_id, time) so a
 * delete reads only the rows it removes.
 */
import { and, asc, eq, gt, isNotNull, isNull, sql, type SQL } from "drizzle-orm";
import type { DrizzleD1Database } from "drizzle-orm/d1";
import { idSchema } from "@soc/shared";
import { notifications, organizations, rollupsHourly, sites, uptimeState } from "./schema.ts";

export interface SiteRef {
  orgId: string;
  siteId: string;
  domainAscii: string;
  timezone: string;
}

export interface QueuedNotification {
  id: string;
  orgId: string;
  channelId: string;
  incidentId: string;
  sentAt: number;
}

export type UptimeRow = typeof uptimeState.$inferSelect;
export type RollupRow = typeof rollupsHourly.$inferInsert;

export const RETENTION_MS = {
  /** Raw security events (SPEC §4). */
  events: 14 * 86_400_000,
  incidents: 90 * 86_400_000,
  notifications: 90 * 86_400_000,
  /** Hourly aggregates, scans, the downtime log and the audit log: 13 months. */
  history: 400 * 86_400_000,
  /** Expired list entries and invitations are kept a month for context. */
  expired: 30 * 86_400_000,
} as const;

/** Retention handles one slice of the sites each hour, so every site once a day. */
export const RETENTION_SLICES = 24;
/** D1 binds at most 100 parameters; a site binds 2, plus the cutoff and limit. */
const SITES_PER_STATEMENT = 45;
const ROWS_PER_CHUNK = 1000;
/** Deletes per purge run, inside the 50-queries-per-invocation free limit. */
const PURGE_CHUNKS = 25;
const HEX = "0123456789abcdef";

/** 0..255 from the last two hex digits of a UUIDv7 id, spread over the slices. */
const sliceOf = (column: string, slice: number): SQL =>
  sql.raw(
    `(((instr('${HEX}', substr(${column}, -2, 1)) - 1) * 16 + instr('${HEX}', substr(${column}, -1)) - 1) % ${RETENTION_SLICES}) = ${Math.trunc(slice) % RETENTION_SLICES}`,
  );

interface Purge {
  table: string;
  /** Columns that identify a row (the primary key). */
  key: string;
  /** The time column the cutoff applies to. */
  time: string;
  keep: number;
  bySite: boolean;
}

const PURGES: readonly Purge[] = [
  {
    table: "security_events",
    key: "org_id, site_id, ts, id",
    time: "ts",
    keep: RETENTION_MS.events,
    bySite: true,
  },
  { table: "incidents", key: "id", time: "last_seen", keep: RETENTION_MS.incidents, bySite: true },
  {
    table: "rollups_hourly",
    key: "org_id, site_id, hour",
    time: "hour",
    keep: RETENTION_MS.history,
    bySite: true,
  },
  { table: "scan_results", key: "id", time: "ts", keep: RETENTION_MS.history, bySite: true },
  { table: "uptime_changes", key: "id", time: "ts", keep: RETENTION_MS.history, bySite: true },
  { table: "lists", key: "id", time: "expires_at", keep: RETENTION_MS.expired, bySite: true },
  {
    table: "notifications",
    key: "id",
    time: "sent_at",
    keep: RETENTION_MS.notifications,
    bySite: false,
  },
  { table: "audit_log", key: "id", time: "ts", keep: RETENTION_MS.history, bySite: false },
  {
    table: "invitations",
    key: "id",
    time: "expires_at",
    keep: RETENTION_MS.expired,
    bySite: false,
  },
];

/** Tables a deleted organisation is removed from, largest first; values are primary keys. */
const ORG_DATA: readonly (readonly [string, string])[] = [
  ["security_events", "org_id, site_id, ts, id"],
  ["incidents", "id"],
  ["notifications", "id"],
  ["rollups_hourly", "org_id, site_id, hour"],
  ["scan_results", "id"],
  ["uptime_changes", "id"],
  ["uptime_state", "org_id, site_id"],
  ["lists", "id"],
  ["rule_overrides", "org_id, site_id, rule_id"],
  ["audit_log", "id"],
  ["invitations", "id"],
  ["notification_channels", "id"],
  ["sites", "id"],
  ["memberships", "org_id, user_id"],
];

function checkId(id: string): string {
  if (!idSchema.safeParse(id).success) throw new Error("invalid id");
  return id;
}

const changes = (r: unknown) => (r as { meta?: { changes?: number } }).meta?.changes ?? 0;

const pairs = (refs: readonly { orgId: string; siteId: string }[]) =>
  sql.join(
    refs.map((r) => sql`(${checkId(r.orgId)}, ${checkId(r.siteId)})`),
    sql`, `,
  );

export function createJobs(db: DrizzleD1Database) {
  /** Deletes up to `limit` rows of `table` matching `where`, by primary key. */
  async function chunk(table: string, key: string, where: SQL, limit: number) {
    const keyed = sql.raw(key.includes(",") ? `(${key})` : key);
    const res = await db.run(
      sql`DELETE FROM ${sql.raw(table)} WHERE ${keyed} IN (SELECT ${sql.raw(key)} FROM ${sql.raw(table)} WHERE ${where} LIMIT ${limit})`,
    );
    return changes(res);
  }

  return {
    /** Verified sites of live organisations (uptime, TLS, scans, rollups). */
    async verifiedSites(limit: number): Promise<SiteRef[]> {
      return db
        .select({
          orgId: sites.orgId,
          siteId: sites.id,
          domainAscii: sites.domainAscii,
          timezone: sites.timezone,
        })
        .from(sites)
        .innerJoin(organizations, eq(organizations.id, sites.orgId))
        .where(and(isNotNull(sites.verifiedAt), isNull(organizations.deletedAt)))
        .orderBy(asc(sites.id))
        .limit(limit);
    },

    /**
     * The verified site most in need of a security scan: one asked for from
     * the dashboard since its last scan first, then (unless `requestedOnly`)
     * any without a scan in `everyMs`.
     */
    async dueScan(now: number, everyMs: number, requestedOnly = false): Promise<SiteRef | null> {
      const lastScan = sql`coalesce((SELECT max(r.ts) FROM scan_results r WHERE r.org_id = ${sites.orgId} AND r.site_id = ${sites.id}), 0)`;
      const requested = sql`${sites.scanRequestedAt} > ${lastScan}`;
      const rows = await db
        .select({
          orgId: sites.orgId,
          siteId: sites.id,
          domainAscii: sites.domainAscii,
          timezone: sites.timezone,
        })
        .from(sites)
        .innerJoin(organizations, eq(organizations.id, sites.orgId))
        .where(
          and(
            isNotNull(sites.verifiedAt),
            isNull(organizations.deletedAt),
            requestedOnly ? requested : sql`(${requested} OR ${lastScan} < ${now - everyMs})`,
          ),
        )
        .orderBy(sql`${sites.scanRequestedAt} IS NULL`, lastScan)
        .limit(1);
      return rows[0] ?? null;
    },

    /** Current uptime state of these sites, in one query. */
    async uptimeStates(refs: readonly { orgId: string; siteId: string }[]): Promise<UptimeRow[]> {
      if (!refs.length) return [];
      return db
        .select()
        .from(uptimeState)
        .where(sql`(${uptimeState.orgId}, ${uptimeState.siteId}) IN (VALUES ${pairs(refs)})`);
    },

    /**
     * When each site was last heard from, and on how many days, since `since`.
     * Reads only those sites' recent rows, through the (org, site, hour) key.
     */
    async recentActivity(
      refs: readonly { orgId: string; siteId: string }[],
      since: number,
    ): Promise<Map<string, { lastHour: number; days: number }>> {
      const out = new Map<string, { lastHour: number; days: number }>();
      for (let i = 0; i < refs.length; i += SITES_PER_STATEMENT) {
        const rows = await db
          .select({
            siteId: rollupsHourly.siteId,
            lastHour: sql<number>`max(${rollupsHourly.hour})`,
            days: sql<number>`count(DISTINCT cast(${rollupsHourly.hour} / 86400000 AS integer))`,
          })
          .from(rollupsHourly)
          .where(
            and(
              sql`(${rollupsHourly.orgId}, ${rollupsHourly.siteId}) IN (VALUES ${pairs(refs.slice(i, i + SITES_PER_STATEMENT))})`,
              gt(rollupsHourly.hour, since),
            ),
          )
          .groupBy(rollupsHourly.orgId, rollupsHourly.siteId);
        for (const r of rows) out.set(r.siteId, { lastHour: r.lastHour, days: r.days });
      }
      return out;
    },

    /**
     * Hourly aggregates for sites already proven to belong to their org (the
     * caller takes org and site from the sites table). Re-running an hour is a
     * no-op.
     */
    async insertRollups(rows: readonly RollupRow[]): Promise<number> {
      for (const r of rows) {
        checkId(r.orgId);
        checkId(r.siteId);
      }
      const perStatement = 9;
      const statements = [];
      for (let i = 0; i < rows.length; i += perStatement) {
        statements.push(
          db
            .insert(rollupsHourly)
            .values(rows.slice(i, i + perStatement))
            .onConflictDoNothing(),
        );
      }
      const [first, ...rest] = statements;
      if (first) await db.batch([first, ...rest]);
      return rows.length;
    },

    /**
     * Retention (SPEC §4) for one slice of the sites and organisations: one
     * delete per table, at most `budget` rows in all. Returns rows per table.
     */
    async purgeExpired(
      now: number,
      slice: number,
      budget: number,
    ): Promise<Record<string, number>> {
      const siteRows = await db
        .select({ orgId: sites.orgId, siteId: sites.id })
        .from(sites)
        .where(sliceOf("sites.id", slice))
        .limit(SITES_PER_STATEMENT);
      const orgRows = await db
        .select({ id: organizations.id })
        .from(organizations)
        .where(sliceOf("organizations.id", slice))
        .limit(SITES_PER_STATEMENT * 2);
      const done: Record<string, number> = {};
      let left = budget;
      for (const p of PURGES) {
        const scope = p.bySite
          ? siteRows.length
            ? sql`(org_id, site_id) IN (VALUES ${pairs(siteRows)})`
            : null
          : orgRows.length
            ? sql`org_id IN (${sql.join(
                orgRows.map((o) => sql`${o.id}`),
                sql`, `,
              )})`
            : null;
        if (!scope || left <= 0) continue;
        const n = await chunk(
          p.table,
          p.key,
          sql`${scope} AND ${sql.raw(p.time)} < ${now - p.keep}`,
          Math.min(left, ROWS_PER_CHUNK),
        );
        if (n) done[p.table] = n;
        left -= n;
      }
      return done;
    },

    /** Workspaces their owners deleted, oldest first. */
    async deletedOrgs(limit: number): Promise<string[]> {
      const rows = await db
        .select({ id: organizations.id })
        .from(organizations)
        .where(isNotNull(organizations.deletedAt))
        .orderBy(asc(organizations.deletedAt))
        .limit(limit);
      return rows.map((r) => r.id);
    },

    /**
     * Removes up to `budget` rows of a deleted workspace (in at most 25
     * deletes), then the workspace itself once nothing is left. Refuses a
     * workspace that isn't deleted.
     */
    async purgeOrg(orgId: string, budget: number): Promise<{ rows: number; done: boolean }> {
      checkId(orgId);
      const [org] = await db
        .select({ deletedAt: organizations.deletedAt })
        .from(organizations)
        .where(eq(organizations.id, orgId))
        .limit(1);
      if (!org) return { rows: 0, done: true };
      if (org.deletedAt === null) throw new Error("workspace is not deleted");
      let rows = 0;
      let chunks = 0;
      for (const [table, key] of ORG_DATA) {
        for (;;) {
          const limit = Math.min(budget - rows, ROWS_PER_CHUNK);
          if (limit <= 0 || chunks >= PURGE_CHUNKS) return { rows, done: false };
          chunks += 1;
          const n = await chunk(table, key, sql`org_id = ${orgId}`, limit);
          rows += n;
          if (n < limit) break;
        }
      }
      await db.delete(organizations).where(eq(organizations.id, orgId));
      return { rows: rows + 1, done: true };
    },

    /** Notifications waiting for a daily digest, oldest first. */
    async queuedNotifications(limit: number): Promise<QueuedNotification[]> {
      return db
        .select({
          id: notifications.id,
          orgId: notifications.orgId,
          channelId: notifications.channelId,
          incidentId: notifications.incidentId,
          sentAt: notifications.sentAt,
        })
        .from(notifications)
        .where(eq(notifications.status, "queued"))
        .orderBy(asc(notifications.sentAt))
        .limit(limit);
    },

    /** Live workspaces with the weekly report on, after a cursor (ids ascending). */
    async reportOrgs(afterId: string, limit: number): Promise<{ orgId: string; name: string }[]> {
      return db
        .select({ orgId: organizations.id, name: organizations.name })
        .from(organizations)
        .where(
          and(
            gt(organizations.id, afterId),
            eq(organizations.weeklyReport, true),
            isNull(organizations.deletedAt),
          ),
        )
        .orderBy(asc(organizations.id))
        .limit(limit);
    },
  };
}

export type Jobs = ReturnType<typeof createJobs>;
