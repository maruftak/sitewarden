import { and, asc, count, eq, isNotNull, lt, or, isNull } from "drizzle-orm";
import { drizzle, type DrizzleD1Database } from "drizzle-orm/d1";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { idSchema, newId, type Id, type Role } from "@soc/shared";
import {
  AUTH_SCHEMA,
  ipReputation,
  memberships,
  organizations,
  passkey,
  session,
  sites,
  user,
} from "./schema.ts";
import { OrgScope, ScopeError } from "./scoped.ts";

export * as schema from "./schema.ts";
export {
  DEFAULT_LIMIT,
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

export interface UserMembership {
  orgId: string;
  orgName: string;
  role: Role;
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
  };
  /** Lookups keyed by the signed-in user, never by tenant. */
  users: {
    memberships(userId: string): Promise<UserMembership[]>;
    /** True when the user has TOTP enabled or at least one passkey (SPEC §12). */
    hasStrongFactor(userId: string): Promise<boolean>;
    markSessionMfaVerified(sessionId: string): Promise<void>;
  };
  /** Cross-tenant reads for the jobs Worker only. Returns ids for re-scoping. */
  jobs: {
    sitesDueForReverify(checkedBefore: number, limit: number): Promise<ReverifyCandidate[]>;
  };
  /** Platform-wide intel; contains no tenant identity (SPEC §9.6). */
  ipReputation: {
    get(ipOrCidr: string): Promise<IpReputation | null>;
  };
}

const MAX_MEMBERSHIPS = 200;

export function createDb(env: DbEnv): Database {
  const db: DrizzleD1Database = drizzle(env.DB);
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
    },
    users: {
      async memberships(userId) {
        return db
          .select({ orgId: memberships.orgId, orgName: organizations.name, role: memberships.role })
          .from(memberships)
          .innerJoin(organizations, eq(organizations.id, memberships.orgId))
          .where(eq(memberships.userId, userId))
          .orderBy(asc(organizations.name))
          .limit(MAX_MEMBERSHIPS);
      },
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
      async markSessionMfaVerified(sessionId) {
        await db
          .update(session)
          .set({ mfaVerifiedAt: new Date() })
          .where(eq(session.id, sessionId));
      },
    },
    jobs: {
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
    },
  };
}

/** Better Auth database adapter. Lives here so only packages/db touches the raw binding. */
export function createAuthAdapter(env: DbEnv): ReturnType<typeof drizzleAdapter> {
  return drizzleAdapter(drizzle(env.DB), { provider: "sqlite", schema: AUTH_SCHEMA });
}
