/**
 * Retries D1 calls that failed before they ran: SQLite lock contention (local
 * dev and E2E, where two Workers share one database file) and D1 refusing a
 * query because it is overloaded. Errors that might follow a commit, like a
 * lost connection, are never retried here: callers decide whether a repeat
 * is safe.
 */
const UNCOMMITTED = /SQLITE_BUSY|database is locked|overloaded|queued for too long/i;
const DELAYS_MS = [25, 100, 400, 1000];

function describe(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  const cause = err.cause instanceof Error ? err.cause.message : "";
  return `${err.message} ${cause}`;
}

export function isUncommitted(err: unknown): boolean {
  return UNCOMMITTED.test(describe(err));
}

export async function retryUncommitted<T>(
  fn: () => Promise<T>,
  delays: readonly number[] = DELAYS_MS,
): Promise<T> {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      const wait = delays[attempt];
      if (wait === undefined || !isUncommitted(err)) throw err;
      await new Promise((resolve) => setTimeout(resolve, wait));
    }
  }
}

type AnyFn = (...args: unknown[]) => unknown;
const RUNS = new Set<PropertyKey>(["run", "all", "first", "raw"]);

/** A D1 binding whose statements and batches retry uncommitted failures. */
export function withRetry(db: D1Database, delays: readonly number[] = DELAYS_MS): D1Database {
  const originals = new WeakMap<object, D1PreparedStatement>();
  const wrap = (stmt: D1PreparedStatement): D1PreparedStatement => {
    const proxy = new Proxy(stmt, {
      get(target, prop) {
        if (prop === "bind") {
          return (...values: unknown[]) => wrap(target.bind(...values));
        }
        const value: unknown = Reflect.get(target, prop, target);
        if (typeof value !== "function") return value;
        if (RUNS.has(prop)) {
          return (...args: unknown[]) =>
            retryUncommitted(
              () => (value as AnyFn).apply(target, args) as Promise<unknown>,
              delays,
            );
        }
        return (value as AnyFn).bind(target);
      },
    });
    originals.set(proxy, stmt);
    return proxy;
  };
  return new Proxy(db, {
    get(target, prop) {
      if (prop === "prepare") return (query: string) => wrap(target.prepare(query));
      if (prop === "batch") {
        return (statements: D1PreparedStatement[]) =>
          retryUncommitted(
            () => target.batch(statements.map((s) => originals.get(s) ?? s)),
            delays,
          );
      }
      const value: unknown = Reflect.get(target, prop, target);
      return typeof value === "function" ? (value as AnyFn).bind(target) : value;
    },
  });
}
