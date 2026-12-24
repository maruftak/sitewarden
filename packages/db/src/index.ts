import { and, asc, count, eq, gte, inArray, isNotNull, isNull, lt, ne, or } from "drizzle-orm";
import { drizzle, type DrizzleD1Database } from "drizzle-orm/d1";
import { alias } from "drizzle-orm/sqlite-core";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { idSchema, newId, type Id, type Role } from "@soc/shared";
import type { incidents, securityEvents } from "./schema.ts";
import {
  AUTH_SCHEMA,
  auditLog,
  backupCodes,
  invitations,
  ipReputation,
  memberships,
  notificationChannels,
  organizations,
  passkey,
  session,
  sites,
  user,
} from "./schema.ts";
import { createDevTraffic, type DevTraffic } from "./dev-traffic.ts";
import { createJobs, type Jobs } from "./jobs.ts";
import { withRetry } from "./retry.ts";
import { OrgScope, ScopeError } from "./scoped.ts";

export * as schema from "./schema.ts";
export {
  RETENTION_MS,
  RETENTION_SLICES,
  type QueuedNotification,
  type RollupRow,
  type SiteRef,
  type UptimeRow,
} from "./jobs.ts";
export type { DevTraffic } from "./dev-traffic.ts";
export {
  DEFAULT_LIMIT,
  MAX_GROUPS,
  MAX_LIMIT,
  NotFoundError,
  OrgScope,
  ScopeError,
  type OrgTable,
  type SiteScope,
  type SiteTable,
} from "./scoped.ts";

/** Workers bindings this package needs. Apps pass their whole env in; only this package reads DB. */
export interface DbEnv {
  DB: D1Database;
}

export type Organization = typeof organizations.$inferSelect;
export type IpReputation = typeof ipReputation.$inferSelect;
export type Site = typeof sites.$inferSelect;
export type Incident = typeof incidents.$inferSelect;
export type Invitation = typeof invitations.$inferSelect;
export type SecurityEvent = typeof securityEvents.$inferSelect;

export interface UserMembership {
  orgId: string;
  orgName: string;
  role: Role;
}

export interface AccountExport {
  user: { id: string; email: string; name: string; emailVerified: boolean; createdAt: number };
  memberships: UserMembership[];
  sessions: {
    createdAt: number;
    lastActiveAt: number;
    ipAddress: string | null;
    userAgent: string | null;
  }[];
  passkeys: { name: string | null; deviceType: string; createdAt: number | null }[];
  twoFactorEnabled: boolean;
}

export interface FactorSummary {
  totp: boolean;
  passkeys: number;
  /** Unused backup codes left. */
  backupCodesLeft: number;
}

export interface AccountEvent {
  action: string;
  ip: string | null;
}

/** What the ingest Worker needs to authenticate a key. Never leaves the server. */
export interface IngestSite {
  orgId: string;
  siteId: string;
  domainAscii: string;
  secretKeyHash: string;
  verified: boolean;
}

export interface ReverifyCandidate {
  orgId: string;
  siteId: string;
  domainAscii: string;
  verifyToken: string;
  verifyMethod: "dns" | "meta" | "file";
  verifyFailures: number;
}

export interface Database {
  /** Every tenant query starts here (SPEC §7 rule 3). */
  forOrg(orgId: string): OrgScope;
  organizations: {
    /** Creates the org and its owner membership in one batch. */
    create(name: string, ownerUserId: string): Promise<Id>;
    /** Callers must have proven membership of orgId first. */
    get(orgId: string): Promise<Organization | null>;
    /**
     * Addresses the org's own members used the dashboard from since `since`
     * (auto-block never blocks them, SPEC §11). Internal only: never returned
     * by an API.
     */
    memberIps(orgId: string, since: number): Promise<string[]>;
    /** Owner and admin settings. Callers must have proven membership first. */
    update(orgId: string, values: { name?: string; weeklyReport?: boolean }): Promise<void>;
    /**
     * Deletes a workspace (SPEC §12): access ends at once (members,
     * invitations, channels and sites go now, so keys stop working); the jobs
     * Worker purges everything else in chunks.
     */
    markDeleted(orgId: string, now: number): Promise<void>;
  };
  /** Lookups keyed by the signed-in user, never by tenant. */
  users: {
    memberships(userId: string): Promise<UserMembership[]>;
    /** True when the user has TOTP enabled or at least one passkey (SPEC §12). */
    hasStrongFactor(userId: string): Promise<boolean>;
    factors(userId: string): Promise<FactorSummary>;
    /** Stamps a passed second factor. `at` carries an earlier proof across session rotation. */
    markSessionMfaVerified(sessionId: string, at?: Date): Promise<void>;
    markPasskeyPrompted(sessionId: string, at?: Date): Promise<void>;
    /** Replaces the user's whole backup-code set with these SHA-256 hashes. */
    replaceBackupCodes(userId: string, codeHashes: string[]): Promise<void>;
    /** Marks one unused code as used. True only for the single caller that consumed it. */
    consumeBackupCode(userId: string, codeHash: string): Promise<boolean>;
    /** Emails for the given users (team pages). At most 200 ids. */
    emailsFor(userIds: string[]): Promise<Map<string, string>>;
    /** User agents of the user's other sessions created since `since` (new-device notices). */
    recentUserAgents(userId: string, exceptSessionId: string, since: number): Promise<string[]>;
    /** What we hold about the user themselves, for a data export (UK GDPR art. 15 and 20). */
    exportData(userId: string): Promise<AccountExport>;
    /** Removes the user; sessions, passkeys, factors and backup codes go with them. */
    deleteAccount(userId: string): Promise<void>;
    /** Other owners of the user's orgs, deduplicated. Empty when the user is the only owner. */
    otherOwnerEmails(userId: string): Promise<string[]>;
    /**
     * Writes an account-level event into the audit log of every org the user
     * belongs to. Org ids come from the user's own memberships, never the caller.
     * Returns how many orgs were written to.
     */
    auditAccountEvent(userId: string, event: AccountEvent): Promise<number>;
  };
  /** Invitation lookup by its (hashed) token: the token selects the tenant. */
  invitations: {
    byTokenHash(tokenHash: string): Promise<Invitation | null>;
  };
  /** Key lookup for the ingest Worker. The key itself selects the tenant. */
  ingest: {
    siteByPublicKey(publicKey: string): Promise<IngestSite | null>;
  };
  /** Local-only Analytics Engine stand-in (ADR 0009). Callers prove site ownership first. */
  devTraffic: DevTraffic;
  /** Cross-tenant reads for the jobs Worker only. Returns ids for re-scoping. */
  jobs: Jobs & {
    sitesDueForReverify(checkedBefore: number, limit: number): Promise<ReverifyCandidate[]>;
  };
  /** Platform-wide intel; contains no tenant identity (SPEC §9.6). */
  ipReputation: {
    get(ipOrCidr: string): Promise<IpReputation | null>;
    /**
     * Notes an incident from this address. `newSite` says whether the calling
     * site hasn't reported it this week: only then does the count of sites
     * grow, so one site's repeat visitor never looks like a wide campaign.
     * Only the IP, categories and that count are kept: never which site or org.
     */
    record(ip: string, categories: string[], newSite: boolean, now?: number): Promise<IpReputation>;
  };
}

const MAX_MEMBERSHIPS = 200;
export const REPUTATION_WINDOW_MS = 7 * 86_400_000;
/** Three sites attacked in a week reach the "known malicious" line (INT-001: 70). */
const REPUTATION_PER_SIGHTING = 25;
/** Owners notified on account recovery. Bounds email use and per-invocation subrequests. */
const MAX_RECOVERY_CONTACTS = 20;
/** D1 allows 100 bound parameters per statement. */
const IDS_PER_STATEMENT = 90;
/** An audit row binds 7. */
const AUDIT_ROWS_PER_STATEMENT = 14;

export function createDb(env: DbEnv): Database {
  const db: DrizzleD1Database = drizzle(withRetry(env.DB));
  const membershipsOf = (userId: string): Promise<UserMembership[]> =>
    db
      .select({ orgId: memberships.orgId, orgName: organizations.name, role: memberships.role })
      .from(memberships)
      .innerJoin(organizations, eq(organizations.id, memberships.orgId))
      .where(eq(memberships.userId, userId))
      .orderBy(asc(organizations.name))
      .limit(MAX_MEMBERSHIPS);
  return {
    forOrg: (orgId) => new OrgScope(db, orgId),
    organizations: {
      async create(name, ownerUserId) {
        const id = newId();
        await db.batch([
          db.insert(organizations).values({ id, name }),
          db.insert(memberships).values({ orgId: id, userId: ownerUserId, role: "owner" }),
        ]);
        return id;
      },
      async get(orgId) {
        if (!idSchema.safeParse(orgId).success) throw new ScopeError("Invalid org id");
        const rows = await db
          .select()
          .from(organizations)
          .where(eq(organizations.id, orgId))
          .limit(1);
        return rows[0] ?? null;
      },
      async update(orgId, values) {
        if (!idSchema.safeParse(orgId).success) throw new ScopeError("Invalid org id");
        const set = Object.fromEntries(Object.entries(values).filter(([, v]) => v !== undefined));
        if (!Object.keys(set).length) return;
        await db.update(organizations).set(set).where(eq(organizations.id, orgId));
      },
      async markDeleted(orgId, now) {
        if (!idSchema.safeParse(orgId).success) throw new ScopeError("Invalid org id");
        await db.batch([
          db.update(organizations).set({ deletedAt: now }).where(eq(organizations.id, orgId)),
          db.delete(memberships).where(eq(memberships.orgId, orgId)),
          db.delete(invitations).where(eq(invitations.orgId, orgId)),
          db.delete(notificationChannels).where(eq(notificationChannels.orgId, orgId)),
          db.delete(sites).where(eq(sites.orgId, orgId)),
        ]);
      },
      async memberIps(orgId, since) {
        if (!idSchema.safeParse(orgId).success) throw new ScopeError("Invalid org id");
        const rows = await db
          .selectDistinct({ ip: session.ipAddress })
          .from(session)
          .innerJoin(memberships, eq(memberships.userId, session.userId))
          .where(
            and(
              eq(memberships.orgId, orgId),
              gte(session.updatedAt, new Date(since)),
              isNotNull(session.ipAddress),
            ),
          )
          .limit(MAX_MEMBERSHIPS);
        return rows.flatMap((r) => (r.ip ? [r.ip.toLowerCase()] : []));
      },
    },
    users: {
      async exportData(userId) {
        const [[u], orgs, sessions, keys] = await Promise.all([
          db.select().from(user).where(eq(user.id, userId)).limit(1),
          membershipsOf(userId),
          db
            .select({
              createdAt: session.createdAt,
              updatedAt: session.updatedAt,
              ipAddress: session.ipAddress,
              userAgent: session.userAgent,
            })
            .from(session)
            .where(eq(session.userId, userId))
            .limit(MAX_MEMBERSHIPS),
          db
            .select({
              name: passkey.name,
              deviceType: passkey.deviceType,
              createdAt: passkey.createdAt,
            })
            .from(passkey)
            .where(eq(passkey.userId, userId))
            .limit(MAX_MEMBERSHIPS),
        ]);
        if (!u) throw new ScopeError("Unknown user");
        return {
          user: {
            id: u.id,
            email: u.email,
            name: u.name,
            emailVerified: Boolean(u.emailVerified),
            createdAt: new Date(u.createdAt).getTime(),
          },
          memberships: orgs,
          sessions: sessions.map((x) => ({
            createdAt: new Date(x.createdAt).getTime(),
            lastActiveAt: new Date(x.updatedAt).getTime(),
            ipAddress: x.ipAddress,
            userAgent: x.userAgent,
          })),
          passkeys: keys.map((k) => ({
            name: k.name,
            deviceType: k.deviceType,
            createdAt: k.createdAt ? new Date(k.createdAt).getTime() : null,
          })),
          twoFactorEnabled: Boolean(u.twoFactorEnabled),
        };
      },
      async deleteAccount(userId) {
        // Memberships have no foreign key to users (they belong to the org's data).
        await db.batch([
          db.delete(memberships).where(eq(memberships.userId, userId)),
          db.delete(user).where(eq(user.id, userId)),
        ]);
      },
      memberships: membershipsOf,
      async hasStrongFactor(userId) {
        const [u] = await db
          .select({ totp: user.twoFactorEnabled })
          .from(user)
          .where(eq(user.id, userId))
          .limit(1);
        if (u?.totp) return true;
        const [p] = await db.select({ n: count() }).from(passkey).where(eq(passkey.userId, userId));
        return (p?.n ?? 0) > 0;
      },
      async factors(userId) {
        const [u] = await db
          .select({ totp: user.twoFactorEnabled })
          .from(user)
          .where(eq(user.id, userId))
          .limit(1);
        const [p] = await db.select({ n: count() }).from(passkey).where(eq(passkey.userId, userId));
        const [b] = await db
          .select({ n: count() })
          .from(backupCodes)
          .where(and(eq(backupCodes.userId, userId), isNull(backupCodes.usedAt)));
        return { totp: Boolean(u?.totp), passkeys: p?.n ?? 0, backupCodesLeft: b?.n ?? 0 };
      },
      async markSessionMfaVerified(sessionId, at = new Date()) {
        await db.update(session).set({ mfaVerifiedAt: at }).where(eq(session.id, sessionId));
      },
      async markPasskeyPrompted(sessionId, at = new Date()) {
        await db.update(session).set({ passkeyPromptAt: at }).where(eq(session.id, sessionId));
      },
      async replaceBackupCodes(userId, codeHashes) {
        const createdAt = Date.now();
        const remove = db.delete(backupCodes).where(eq(backupCodes.userId, userId));
        if (codeHashes.length === 0) {
          await remove;
          return;
        }
        await db.batch([
          remove,
          db
            .insert(backupCodes)
            .values(codeHashes.map((codeHash) => ({ userId, codeHash, createdAt }))),
        ]);
      },
      async consumeBackupCode(userId, codeHash) {
        const res = await db
          .update(backupCodes)
          .set({ usedAt: Date.now() })
          .where(
            and(
              eq(backupCodes.userId, userId),
              eq(backupCodes.codeHash, codeHash),
              isNull(backupCodes.usedAt),
            ),
          )
          .run();
        return res.meta.changes === 1;
      },
      async emailsFor(userIds) {
        const ids = [...new Set(userIds)].slice(0, MAX_MEMBERSHIPS);
        const chunks: string[][] = [];
        for (let i = 0; i < ids.length; i += IDS_PER_STATEMENT) {
          chunks.push(ids.slice(i, i + IDS_PER_STATEMENT));
        }
        const results = await Promise.all(
          chunks.map((chunk) =>
            db.select({ id: user.id, email: user.email }).from(user).where(inArray(user.id, chunk)),
          ),
        );
        return new Map(results.flat().map((r) => [r.id, r.email]));
      },
      async recentUserAgents(userId, exceptSessionId, since) {
        const rows = await db
          .select({ ua: session.userAgent })
          .from(session)
          .where(
            and(
              eq(session.userId, userId),
              ne(session.id, exceptSessionId),
              gte(session.createdAt, new Date(since)),
            ),
          )
          .limit(50);
        return rows.map((r) => r.ua ?? "");
      },
      async otherOwnerEmails(userId) {
        const mine = alias(memberships, "mine");
        const myOrgs = db.select({ orgId: mine.orgId }).from(mine).where(eq(mine.userId, userId));
        const owners = await db
          .selectDistinct({ email: user.email })
          .from(memberships)
          .innerJoin(user, eq(user.id, memberships.userId))
          .where(
            and(
              inArray(memberships.orgId, myOrgs),
              eq(memberships.role, "owner"),
              ne(memberships.userId, userId),
            ),
          )
          .orderBy(asc(user.email))
          .limit(MAX_RECOVERY_CONTACTS);
        return owners.map((o) => o.email);
      },
      async auditAccountEvent(userId, event) {
        const orgs = await db
          .select({ orgId: memberships.orgId })
          .from(memberships)
          .where(eq(memberships.userId, userId))
          .limit(MAX_MEMBERSHIPS);
        const ts = Date.now();
        const rows = orgs.map(({ orgId }) => ({
          id: newId(),
          orgId,
          actorId: userId,
          action: event.action,
          target: userId,
          ip: event.ip,
          ts,
        }));
        const [first, ...rest] = Array.from(
          { length: Math.ceil(rows.length / AUDIT_ROWS_PER_STATEMENT) },
          (_, i) =>
            db
              .insert(auditLog)
              .values(rows.slice(i * AUDIT_ROWS_PER_STATEMENT, (i + 1) * AUDIT_ROWS_PER_STATEMENT)),
        );
        if (first) await db.batch([first, ...rest]);
        return rows.length;
      },
    },
    devTraffic: createDevTraffic(db),
    invitations: {
      async byTokenHash(tokenHash) {
        if (!/^[0-9a-f]{64}$/.test(tokenHash)) return null;
        const [row] = await db
          .select()
          .from(invitations)
          .where(eq(invitations.tokenHash, tokenHash))
          .limit(1);
        return row ?? null;
      },
    },
    ingest: {
      async siteByPublicKey(publicKey) {
        const [row] = await db
          .select({
            orgId: sites.orgId,
            siteId: sites.id,
            domainAscii: sites.domainAscii,
            secretKeyHash: sites.secretKeyHash,
            verifiedAt: sites.verifiedAt,
          })
          .from(sites)
          .where(eq(sites.publicKey, publicKey))
          .limit(1);
        if (!row) return null;
        const { verifiedAt, ...rest } = row;
        return { ...rest, verified: verifiedAt !== null };
      },
    },
    jobs: {
      ...createJobs(db),
      async sitesDueForReverify(checkedBefore, limit) {
        const rows = await db
          .select({
            orgId: sites.orgId,
            siteId: sites.id,
            domainAscii: sites.domainAscii,
            verifyToken: sites.verifyToken,
            verifyMethod: sites.verifyMethod,
            verifyFailures: sites.verifyFailures,
          })
          .from(sites)
          .where(
            and(
              isNotNull(sites.verifiedAt),
              isNotNull(sites.verifyMethod),
              or(isNull(sites.verifyCheckedAt), lt(sites.verifyCheckedAt, checkedBefore)),
            ),
          )
          .orderBy(asc(sites.verifyCheckedAt))
          .limit(limit);
        return rows.filter((r): r is ReverifyCandidate => r.verifyMethod !== null);
      },
    },
    ipReputation: {
      async get(ipOrCidr) {
        const rows = await db
          .select()
          .from(ipReputation)
          .where(eq(ipReputation.ipOrCidr, ipOrCidr))
          .limit(1);
        return rows[0] ?? null;
      },
      async record(ip, categories, newSite, now = Date.now()) {
        const [current] = await db
          .select()
          .from(ipReputation)
          .where(eq(ipReputation.ipOrCidr, ip))
          .limit(1);
        // A week-old sighting no longer says much: start counting again.
        const fresh = !current || now - current.lastSeen > REPUTATION_WINDOW_MS;
        const seen = fresh ? 1 : current.seenOnSitesCount + (newSite ? 1 : 0);
        const merged = [...new Set([...(fresh ? [] : current.categories), ...categories])].slice(
          0,
          20,
        );
        const row = {
          ipOrCidr: ip,
          score: Math.min(100, seen * REPUTATION_PER_SIGHTING),
          categories: merged,
          lastSeen: now,
          seenOnSitesCount: seen,
        };
        await db
          .insert(ipReputation)
          .values(row)
          .onConflictDoUpdate({ target: ipReputation.ipOrCidr, set: row });
        return row;
      },
    },
  };
}

/** Better Auth database adapter. Lives here so only packages/db touches the raw binding. */
export function createAuthAdapter(env: DbEnv): ReturnType<typeof drizzleAdapter> {
  return drizzleAdapter(drizzle(withRetry(env.DB)), { provider: "sqlite", schema: AUTH_SCHEMA });
}
