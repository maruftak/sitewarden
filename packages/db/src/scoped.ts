/**
 * Scoped data layer (SPEC §7). The only way the rest of the codebase reaches
 * D1. Every select, update and delete gets `org_id = ?` (and `site_id = ?` for
 * site scopes) ANDed onto the caller's condition; every insert has org_id
 * (and site_id) overwritten. Scope ids cannot be changed through update().
 */
import { count, eq, getTableColumns, sql, type InferSelectModel, type SQL } from "drizzle-orm";
import type { DrizzleD1Database } from "drizzle-orm/d1";
import type { AnySQLiteColumn, SQLiteTable } from "drizzle-orm/sqlite-core";
import { idSchema } from "@soc/shared";
import { sites } from "./schema.ts";

export type OrgTable = SQLiteTable & { orgId: AnySQLiteColumn };
export type SiteTable = OrgTable & { siteId: AnySQLiteColumn };

type ScopeKeys = "orgId" | "siteId";
export type ScopedInsert<T extends OrgTable> = Omit<T["$inferInsert"], ScopeKeys>;
export type ScopedUpdate<T extends OrgTable> = Partial<Omit<T["$inferInsert"], ScopeKeys>>;

export interface InsertOptions {
  /** Skip rows whose key already exists, so a retried write can't fail or duplicate. */
  ignoreExisting?: boolean;
}

export interface SelectOptions {
  where?: SQL;
  orderBy?: SQL | AnySQLiteColumn;
  limit?: number;
  offset?: number;
}

export const DEFAULT_LIMIT = 100;
/** D1 allows at most 100 bound parameters per statement. */
const MAX_BOUND_PARAMS = 100;
export const MAX_LIMIT = 1000;
/** Grouped rows are small and already summed, so reports may read more of them. */
export const MAX_GROUPS = 5000;

export class ScopeError extends Error {
  override name = "ScopeError";
}

export class NotFoundError extends Error {
  override name = "NotFoundError";
}

function assertId(value: string, label: string): void {
  if (!idSchema.safeParse(value).success) throw new ScopeError(`Invalid ${label}`);
}

/** AND every condition, each parenthesised so a caller's OR cannot escape the scope. */
function allOf(...conditions: SQL[]): SQL {
  return sql.join(
    conditions.map((c) => sql`(${c})`),
    sql` and `,
  );
}

function clampLimit(limit: number | undefined, max = MAX_LIMIT): number {
  if (limit === undefined) return DEFAULT_LIMIT;
  if (!Number.isInteger(limit) || limit < 1) throw new ScopeError("Invalid limit");
  return Math.min(limit, max);
}

function stripScopeKeys<V extends object>(values: V): V {
  const copy = { ...values } as Record<string, unknown>;
  delete copy.orgId;
  delete copy.siteId;
  return copy as V;
}

/**
 * Shared query logic. `scope` holds the fixed column values for this scope;
 * `filter(table)` builds the matching WHERE fragment.
 */
abstract class BaseScope<TBase extends OrgTable> {
  protected constructor(protected readonly db: DrizzleD1Database) {}

  protected abstract filter(table: TBase): SQL;
  protected abstract scopeValues():
    Record<ScopeKeys, string> | Pick<Record<ScopeKeys, string>, "orgId">;

  private where(table: TBase, extra?: SQL): SQL {
    return extra ? allOf(this.filter(table), extra) : this.filter(table);
  }

  async select<T extends TBase>(
    table: T,
    opts: SelectOptions = {},
  ): Promise<InferSelectModel<T>[]> {
    const base = this.db
      .select()
      .from(table as SQLiteTable)
      .where(this.where(table, opts.where))
      .$dynamic();
    const ordered = opts.orderBy ? base.orderBy(opts.orderBy) : base;
    const rows = await ordered.limit(clampLimit(opts.limit)).offset(opts.offset ?? 0);
    return rows as InferSelectModel<T>[];
  }

  async first<T extends TBase>(table: T, where?: SQL): Promise<InferSelectModel<T> | null> {
    const rows = await this.select(table, { where, limit: 1 });
    return rows[0] ?? null;
  }

  /**
   * Counts rows grouped by the given keys, inside the scope. Keys are columns
   * or SQL expressions built by the caller from fixed columns and numbers.
   */
  async groupCount<T extends TBase, K extends string>(
    table: T,
    keys: Record<K, SQL | AnySQLiteColumn>,
    opts: { where?: SQL; limit?: number; sum?: AnySQLiteColumn } = {},
  ): Promise<(Record<K, unknown> & { n: number })[]> {
    const groups = Object.values(keys) as (SQL | AnySQLiteColumn)[];
    const n = opts.sum ? sql<number>`coalesce(sum(${opts.sum}), 0)` : count();
    const rows = await this.db
      .select({ ...(keys as Record<string, SQL | AnySQLiteColumn>), n })
      .from(table as SQLiteTable)
      .where(this.where(table, opts.where))
      .groupBy(...groups)
      .limit(clampLimit(opts.limit ?? MAX_LIMIT, MAX_GROUPS));
    return rows as (Record<K, unknown> & { n: number })[];
  }

  /** Sums several columns per group, inside the scope, in one pass. */
  async groupSum<T extends TBase, K extends string, S extends string>(
    table: T,
    keys: Record<K, SQL | AnySQLiteColumn>,
    sums: Record<S, AnySQLiteColumn>,
    opts: { where?: SQL; limit?: number } = {},
  ): Promise<(Record<K, unknown> & Record<S, number>)[]> {
    const groups = Object.values(keys) as (SQL | AnySQLiteColumn)[];
    const totals = Object.fromEntries(
      Object.entries(sums).map(([k, col]) => [
        k,
        sql<number>`coalesce(sum(${col as AnySQLiteColumn}), 0)`,
      ]),
    );
    const rows = await this.db
      .select({ ...(keys as Record<string, SQL | AnySQLiteColumn>), ...totals })
      .from(table as SQLiteTable)
      .where(this.where(table, opts.where))
      .groupBy(...groups)
      .limit(clampLimit(opts.limit ?? MAX_LIMIT, MAX_GROUPS));
    return rows as (Record<K, unknown> & Record<S, number>)[];
  }

  async count<T extends TBase>(table: T, where?: SQL): Promise<number> {
    const rows = await this.db
      .select({ n: count() })
      .from(table as SQLiteTable)
      .where(this.where(table, where));
    return rows[0]?.n ?? 0;
  }

  /**
   * Inserts one or many rows. Large lists are split into statements under
   * D1's 100 bound parameters each and sent as one batch.
   */
  async insert<T extends TBase>(
    table: T,
    values: NoInfer<ScopedInsert<T> | ScopedInsert<T>[]>,
    options: InsertOptions = {},
  ): Promise<void> {
    const list = Array.isArray(values) ? values : [values];
    if (list.length === 0) return;
    const scoped = list.map((v) => ({ ...stripScopeKeys(v), ...this.scopeValues() }));
    const columns = Object.keys(getTableColumns(table as SQLiteTable)).length;
    const perStatement = Math.max(1, Math.floor(MAX_BOUND_PARAMS / columns));
    const statements = [];
    for (let i = 0; i < scoped.length; i += perStatement) {
      const insert = this.db
        .insert(table as SQLiteTable)
        .values(scoped.slice(i, i + perStatement) as never);
      statements.push(options.ignoreExisting ? insert.onConflictDoNothing() : insert);
    }
    const [first, ...rest] = statements;
    if (first) await this.db.batch([first, ...rest]);
  }

  /** Returns the number of rows changed. */
  async update<T extends TBase>(
    table: T,
    set: NoInfer<ScopedUpdate<T>>,
    where?: SQL,
  ): Promise<number> {
    const clean = stripScopeKeys(set);
    if (Object.keys(clean).length === 0) return 0;
    const res = await this.db
      .update(table as SQLiteTable)
      .set(clean as never)
      .where(this.where(table, where))
      .run();
    return res.meta.changes;
  }

  /** Returns the number of rows deleted. */
  async delete<T extends TBase>(table: T, where?: SQL): Promise<number> {
    const res = await this.db
      .delete(table as SQLiteTable)
      .where(this.where(table, where))
      .run();
    return res.meta.changes;
  }
}

export class OrgScope extends BaseScope<OrgTable> {
  constructor(
    db: DrizzleD1Database,
    readonly orgId: string,
  ) {
    super(db);
    assertId(orgId, "org id");
  }

  protected filter(table: OrgTable): SQL {
    return eq(table.orgId, this.orgId);
  }

  protected scopeValues() {
    return { orgId: this.orgId };
  }

  /**
   * Narrow to one site. Throws NotFoundError unless the site belongs to this
   * org, so a foreign site id can never be used to write into another tenant.
   */
  async forSite(siteId: string): Promise<SiteScope> {
    assertId(siteId, "site id");
    const site = await this.first(sites, eq(sites.id, siteId));
    if (!site) throw new NotFoundError("Site not found");
    return new SiteScope(this.db, this.orgId, siteId);
  }
}

class SiteScope extends BaseScope<SiteTable> {
  /** Not exported as a value: only OrgScope.forSite() can build one, after proving ownership. */
  constructor(
    db: DrizzleD1Database,
    readonly orgId: string,
    readonly siteId: string,
  ) {
    super(db);
  }

  protected filter(table: SiteTable): SQL {
    return allOf(eq(table.orgId, this.orgId), eq(table.siteId, this.siteId));
  }

  protected scopeValues() {
    return { orgId: this.orgId, siteId: this.siteId };
  }
}

export type { SiteScope };
