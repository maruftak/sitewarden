import { EventEmitter } from "node:events";
import { afterEach, describe, expect, test, vi } from "vitest";
import { eventBatchSchema } from "@soc/shared";
import { verifySignature } from "../../../apps/ingest/src/lib/signature.ts";
import { createMonitor, maskIdentifier, type MonitorOptions } from "../src/index.ts";
import { IngestClient } from "../src/client.ts";
import { sha256Hex } from "../src/crypto.ts";
import { hashIdentifier } from "../src/identity.ts";

const SITE_KEY = `pk_live_${"ab".repeat(12)}`;
const SECRET = "sk_live_test-secret";

interface Sent {
  url: string;
  headers: Headers;
  body: string;
}

function fakeIngest(statuses: number[] = []) {
  const sent: Sent[] = [];
  const fetchFn = vi.fn(async (url: string, init: RequestInit) => {
    sent.push({ url, headers: new Headers(init.headers), body: String(init.body) });
    const status = statuses.shift() ?? 202;
    if (status === 0) throw new TypeError("network down");
    return new Response(null, { status });
  });
  return { sent, fetch: fetchFn as unknown as typeof fetch };
}

function monitorWith(ingest: ReturnType<typeof fakeIngest>, extra: Partial<MonitorOptions> = {}) {
  return createMonitor({
    siteKey: SITE_KEY,
    secretKey: SECRET,
    endpoint: "https://in.example.com",
    fetch: ingest.fetch,
    ...extra,
  });
}

const events = (s: Sent) => eventBatchSchema.parse(JSON.parse(s.body)).events;

afterEach(() => vi.useRealTimers());

describe("contract with the ingest Worker", () => {
  test("batches are signed the way ingest verifies them and pass its schema", async () => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest);
    m.auth({
      type: "login.failure",
      identifier: "Jane@Example.com ",
      reason: "bad_password",
      req: {
        method: "post",
        url: "/login?password=hunter2&next=/admin",
        headers: {
          "user-agent": "curl/8",
          "cf-connecting-ip": "203.0.113.4",
          "cf-ipcountry": "NL",
        },
      },
    });
    await m.flush();
    const [s] = ingest.sent;
    expect(s?.url).toBe("https://in.example.com/v1/events");
    expect(s?.headers.get("x-site-key")).toBe(SITE_KEY);
    const key = await sha256Hex(SECRET);
    expect(
      await verifySignature(
        key,
        s?.headers.get("x-timestamp") ?? "",
        s?.headers.get("x-signature") ?? "",
        s?.body ?? "",
        Date.now(),
      ),
    ).toEqual({ ok: true });
    const [e] = events(s as Sent);
    expect(e).toMatchObject({
      type: "auth.login.failure",
      ip: "203.0.113.4",
      method: "POST",
      path: "/login",
      query: "password=[REDACTED]&next=/admin",
      country: "NL",
      reason: "bad_password",
      identifierHint: "J***@E***.com",
      identifierHash: await hashIdentifier(key, "jane@example.com"),
    });
    expect(s?.body).not.toContain("Jane@Example.com");
    expect(s?.body).not.toContain("hunter2");
  });
});

describe("batching", () => {
  test("sends every 5 seconds, or at 50 events", async () => {
    vi.useFakeTimers();
    const ingest = fakeIngest();
    const m = monitorWith(ingest);
    m.event("app.error");
    await vi.advanceTimersByTimeAsync(4_000);
    expect(ingest.sent).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(1_500);
    // Signing uses real WebCrypto work, which fake timers don't drive.
    await vi.waitFor(() => expect(ingest.sent).toHaveLength(1));

    for (let i = 0; i < 50; i++) m.event("admin.action");
    await vi.advanceTimersByTimeAsync(0);
    await m.flush();
    expect(ingest.sent).toHaveLength(2);
    expect(events(ingest.sent[1] as Sent)).toHaveLength(50);
    await m.close();
  });

  test("a full queue drops the oldest events and counts them", async () => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest, { maxQueue: 3, maxBatch: 100, flushIntervalMs: 60_000 });
    for (const reason of ["a", "b", "c", "d", "e"]) m.event("admin.action", { reason });
    await m.flush();
    expect(m.stats()).toMatchObject({ dropped: 2, sent: 3 });
    expect(events(ingest.sent[0] as Sent).map((e) => e.reason)).toEqual(["c", "d", "e"]);
  });

  test("outages and overload are retried; rejections are dropped and reported", async () => {
    const onError = vi.fn();
    const ingest = fakeIngest([0, 503, 401]);
    const m = monitorWith(ingest, { onError });
    m.event("app.error");
    await m.flush();
    expect(m.stats()).toMatchObject({ failed: 1, queued: 1 });
    await m.flush();
    expect(m.stats()).toMatchObject({ failed: 2, queued: 1 });
    await m.flush();
    expect(m.stats()).toMatchObject({ dropped: 1, queued: 0, sent: 0 });
    expect(onError.mock.calls.at(-1)?.[0].message).toContain("check siteKey and secretKey");
    await m.flush();
    expect(ingest.sent).toHaveLength(3);
  });

  test("retries never exceed the queue bound", async () => {
    const ingest = fakeIngest([0]);
    const client = new IngestClient({
      siteKey: SITE_KEY,
      secretKey: SECRET,
      endpoint: "https://in.example.com",
      fetch: ingest.fetch,
      maxQueue: 2,
      maxBatch: 2,
      flushIntervalMs: 60_000,
    });
    client.push({ type: "app.error", ts: 1, ip: "x" });
    client.push({ type: "app.error", ts: 2, ip: "x" });
    const sending = client.flush();
    client.push({ type: "app.error", ts: 3, ip: "x" });
    client.push({ type: "app.error", ts: 4, ip: "x" });
    await sending;
    expect(client.stats.queued).toBeLessThanOrEqual(2);
    expect(client.stats.dropped).toBeGreaterThan(0);
    await client.close();
  });

  test("a throwing error handler can't break the app", async () => {
    const m = monitorWith(fakeIngest([400]), {
      onError: () => {
        throw new Error("handler bug");
      },
    });
    m.event("app.error");
    await expect(m.flush()).resolves.toBeUndefined();
  });
});

describe("ordering", () => {
  test("events keep the order they happened in, though identifiers take time to hash", async () => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest);
    const req = { method: "POST", url: "/login", headers: { "cf-connecting-ip": "203.0.113.9" } };
    m.auth({ type: "login.failure", identifier: "a@shop.example", req });
    m.auth({ type: "login.failure", identifier: "b@shop.example", req });
    m.request(
      { method: "GET", url: "/after", headers: req.headers },
      { status: 200, durationMs: 1 },
    );
    m.auth({ type: "login.success", identifier: "c@shop.example", req });
    await m.flush();
    const sent = events(ingest.sent[0] as Sent);
    expect(sent.map((e) => e.type)).toEqual([
      "auth.login.failure",
      "auth.login.failure",
      "request",
      "auth.login.success",
    ]);
    // Each keeps the time it happened, not the time hashing finished.
    expect(sent.map((e) => e.ts)).toEqual([...sent.map((e) => e.ts)].sort((a, b) => a - b));
  });
});

describe("configuration", () => {
  test.each([
    [{ siteKey: "sk_live_x" }, "siteKey"],
    [{ secretKey: "pk_live_x" }, "secretKey"],
    [{ endpoint: "http://in.example.com" }, "https"],
  ])("rejects %o", (bad, message) => {
    expect(() =>
      createMonitor({
        siteKey: SITE_KEY,
        secretKey: SECRET,
        endpoint: "https://in.example.com",
        ...bad,
      }),
    ).toThrow(message);
  });

  test("allows plain http to a local ingest for development", () => {
    expect(() =>
      createMonitor({ siteKey: SITE_KEY, secretKey: SECRET, endpoint: "http://127.0.0.1:8788" }),
    ).not.toThrow();
  });
});

describe("framework adapters", () => {
  test("Express: records status, duration and size when the response finishes", async () => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest);
    const res = Object.assign(new EventEmitter(), {
      statusCode: 404,
      getHeader: (n: string) => (n === "content-length" ? "512" : undefined),
    });
    const next = vi.fn();
    m.express()(
      {
        method: "GET",
        originalUrl: "/wp-admin?x=1",
        ip: "198.51.100.7",
        headers: { "user-agent": "Mozilla/5.0" },
      },
      res,
      next,
    );
    expect(next).toHaveBeenCalled();
    res.emit("finish");
    res.emit("close");
    await m.flush();
    const all = events(ingest.sent[0] as Sent);
    expect(all).toHaveLength(1);
    expect(all[0]).toMatchObject({
      type: "request",
      ip: "198.51.100.7",
      path: "/wp-admin",
      status: 404,
      bytes: 512,
    });
    expect(all[0]?.durationMs).toBeGreaterThanOrEqual(0);
  });

  test("Fastify: onResponse hook", async () => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest);
    type Hook = (req: unknown, reply: unknown) => Promise<void>;
    const hooks: Hook[] = [];
    const done = vi.fn();
    m.fastify()({ addHook: (_n, fn) => hooks.push(fn as Hook) }, {}, done);
    expect(done).toHaveBeenCalled();
    await hooks[0]?.(
      {
        raw: {
          method: "POST",
          url: "/api/login",
          headers: { "x-forwarded-for": "203.0.113.9, 10.0.0.1" },
        },
        headers: {},
      },
      { statusCode: 401, elapsedTime: 12.34 },
    );
    await m.flush();
    expect(events(ingest.sent[0] as Sent)[0]).toMatchObject({
      ip: "203.0.113.9",
      status: 401,
      durationMs: 12.3,
    });
  });

  test("Next.js middleware: records the request and flushes via waitUntil", async () => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest);
    const waits: Promise<unknown>[] = [];
    m.next(
      new Request("https://shop.example/menu?email=a@b.c", {
        headers: { "cf-connecting-ip": "203.0.113.2" },
      }),
      { waitUntil: (p) => void waits.push(p) },
    );
    await Promise.all(waits);
    const [e] = events(ingest.sent[0] as Sent);
    expect(e).toMatchObject({
      type: "request",
      path: "/menu",
      query: "email=[REDACTED]",
      ip: "203.0.113.2",
    });
    m.next(new Request("https://shop.example/"));
    await m.flush();
  });

  test("falls back to the socket address", async () => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest);
    m.request(
      { url: "/", headers: {}, socket: { remoteAddress: "192.0.2.4" } },
      { status: 200, durationMs: 1 },
    );
    m.request({ url: "/", headers: {} }, { status: 200, durationMs: 1 });
    await m.flush();
    expect(events(ingest.sent[0] as Sent).map((e) => e.ip)).toEqual(["192.0.2.4", "unknown"]);
  });
});

test("identifier masks", () => {
  expect(maskIdentifier("jane@gmail.com")).toBe("j***@g***.com");
  expect(maskIdentifier("admin")).toBe("a***");
  expect(maskIdentifier("  ")).toBe("");
  expect(maskIdentifier("x@localhost")).toBe("x***@l***");
});
