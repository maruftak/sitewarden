import { env } from "cloudflare:test";
import { describe, expect, test } from "vitest";
import { newId } from "@soc/shared";
import { createDb, schema } from "../src/index.ts";
import { isUncommitted, retryUncommitted, withRetry } from "../src/retry.ts";

const NO_WAIT = [0, 0, 0];
const busy = () =>
  new Error("Failed query: insert into x", {
    cause: new Error("D1_ERROR: database is locked: SQLITE_BUSY"),
  });

describe("retryUncommitted", () => {
  test("repeats a call that failed before it ran, then returns its result", async () => {
    let calls = 0;
    const result = await retryUncommitted(async () => {
      calls += 1;
      if (calls < 3) throw busy();
      return "ok";
    }, NO_WAIT);
    expect(result).toBe("ok");
    expect(calls).toBe(3);
  });

  test("gives up after the last delay", async () => {
    let calls = 0;
    await expect(
      retryUncommitted(async () => {
        calls += 1;
        throw busy();
      }, NO_WAIT),
    ).rejects.toThrow("Failed query");
    expect(calls).toBe(4);
  });

  test("never repeats an error that might follow a commit", async () => {
    let calls = 0;
    await expect(
      retryUncommitted(async () => {
        calls += 1;
        throw new Error("D1_ERROR: Network connection lost.");
      }, NO_WAIT),
    ).rejects.toThrow("Network connection lost");
    expect(calls).toBe(1);
  });

  test("recognises lock and overload errors only", () => {
    expect(isUncommitted(busy())).toBe(true);
    expect(isUncommitted(new Error("D1 DB is overloaded. Requests queued for too long."))).toBe(
      true,
    );
    expect(isUncommitted(new Error("UNIQUE constraint failed: incidents.id"))).toBe(false);
    expect(isUncommitted("SQLITE_BUSY")).toBe(true);
  });
});

/** A D1 binding whose first `failures` calls report a locked database. */
function flaky(failures: number) {
  let left = failures;
  const calls: string[] = [];
  const maybeFail = (name: string) => {
    calls.push(name);
    if (left > 0) {
      left -= 1;
      throw busy();
    }
  };
  const stmt = (sql: string): D1PreparedStatement =>
    ({
      sql,
      bind: () => stmt(sql),
      run: async () => (maybeFail("run"), { success: true, results: [], meta: {} }),
      all: async () => (maybeFail("all"), { success: true, results: [{ n: 1 }], meta: {} }),
      first: async () => (maybeFail("first"), { n: 1 }),
      raw: async () => (maybeFail("raw"), [[1]]),
    }) as unknown as D1PreparedStatement;
  const db = {
    prepare: (sql: string) => stmt(sql),
    batch: async (list: D1PreparedStatement[]) => {
      maybeFail("batch");
      return list.map((s) => ({ sql: (s as unknown as { sql: string }).sql }));
    },
    exec: async () => ({ count: 0, duration: 0 }),
  } as unknown as D1Database;
  return { db, calls };
}

describe("withRetry", () => {
  test("statements retry each way of running", async () => {
    for (const run of ["run", "all", "first", "raw"] as const) {
      const { db, calls } = flaky(2);
      const stmt = withRetry(db, NO_WAIT).prepare("select 1").bind(1);
      await (stmt[run] as () => Promise<unknown>).call(stmt);
      expect(calls).toEqual([run, run, run]);
    }
  });

  test("batches retry and receive the original statements", async () => {
    const { db, calls } = flaky(1);
    const wrapped = withRetry(db, NO_WAIT);
    const out = await wrapped.batch([wrapped.prepare("a"), wrapped.prepare("b").bind(2)]);
    expect(out).toEqual([{ sql: "a" }, { sql: "b" }]);
    expect(calls).toEqual(["batch", "batch"]);
  });

  test("other members pass straight through", async () => {
    const { db } = flaky(0);
    const wrapped = withRetry(db, NO_WAIT);
    expect(await wrapped.exec("pragma x")).toEqual({ count: 0, duration: 0 });
    expect((wrapped.prepare("q") as unknown as { sql: string }).sql).toBe("q");
  });

  test("drizzle works unchanged through the wrapper on real D1", async () => {
    const orgId = newId();
    const scope = createDb(env).forOrg(orgId);
    const row = { id: newId(), actorId: "system", action: "test", target: null, ip: null, ts: 1 };
    await scope.insert(schema.auditLog, [row, { ...row, id: newId() }]);
    // A repeated write of the same key is skipped, not an error.
    await scope.insert(schema.auditLog, row, { ignoreExisting: true });
    await expect(scope.insert(schema.auditLog, row)).rejects.toThrow();
    expect(await scope.count(schema.auditLog)).toBe(2);
  });
});
