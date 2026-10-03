import { eq } from "drizzle-orm";
import { drizzle, type DrizzleD1Database } from "drizzle-orm/d1";
import { idSchema, newId, type Id } from "@soc/shared";
import { ipReputation, organizations } from "./schema.ts";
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

export interface Database {
  /** Every tenant query starts here (SPEC §7 rule 3). */
  forOrg(orgId: string): OrgScope;
  organizations: {
    create(name: string): Promise<Id>;
    /** Callers must have proven membership of orgId first. */
    get(orgId: string): Promise<Organization | null>;
  };
  /** Platform-wide intel; contains no tenant identity (SPEC §9.6). */
  ipReputation: {
    get(ipOrCidr: string): Promise<IpReputation | null>;
  };
}

export function createDb(env: DbEnv): Database {
  const db: DrizzleD1Database = drizzle(env.DB);
  return {
    forOrg: (orgId) => new OrgScope(db, orgId),
    organizations: {
      async create(name) {
        const id = newId();
        await db.insert(organizations).values({ id, name });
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
