import { expect, test } from "vitest";
import { collectSchema, eventBatchSchema, serverEventSchema } from "../src/events.ts";

const pk = `pk_live_${"a".repeat(24)}`;

test("collect: strips unknown fields and truncates long strings", () => {
  const out = collectSchema.parse({ k: pk, p: "/x".repeat(2000), cookie: "sid=1", sw: 1280 });
  expect(out).not.toHaveProperty("cookie");
  expect(out.p.length).toBe(2048);
  expect(out.sw).toBe(1280);
});

test("collect: rejects a malformed key and impossible numbers", () => {
  expect(collectSchema.safeParse({ k: "sk_live_x", p: "/" }).success).toBe(false);
  expect(collectSchema.safeParse({ k: pk, p: "/", sw: -1 }).success).toBe(false);
  expect(collectSchema.safeParse({ k: pk, p: "/", sw: 1.5 }).success).toBe(false);
});

test("server events: known types only; bodies and headers never survive", () => {
  const ok = serverEventSchema.parse({
    type: "auth.login.failure",
    ts: 1,
    ip: "203.0.113.7",
    body: "password=x",
    headers: { authorization: "Bearer x", cookie: "a=1" },
    identifierHash: "f".repeat(64),
  });
  expect(ok).not.toHaveProperty("body");
  expect(ok).not.toHaveProperty("headers");
  expect(serverEventSchema.safeParse({ type: "evil", ts: 1, ip: "x" }).success).toBe(false);
  expect(
    serverEventSchema.safeParse({ type: "request", ts: 1, ip: "x", identifierHash: "a@b.c" })
      .success,
  ).toBe(false);
});

test("batches hold 1 to 100 events", () => {
  const e = { type: "request", ts: 1, ip: "203.0.113.7" };
  expect(eventBatchSchema.safeParse({ events: [] }).success).toBe(false);
  expect(eventBatchSchema.safeParse({ events: Array(100).fill(e) }).success).toBe(true);
  expect(eventBatchSchema.safeParse({ events: Array(101).fill(e) }).success).toBe(false);
});
