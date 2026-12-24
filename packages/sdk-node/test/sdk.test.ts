import { EventEmitter } from "node:events";
import { afterEach, describe, expect, test, vi } from "vitest";
import { connectionCode, eventBatchSchema, VERIFY_PATH } from "@soc/shared";
import { verifySignature } from "../../../apps/ingest/src/lib/signature.ts";
import {
  createMonitor,
  maskIdentifier,
  NEXT_WAIT_MS,
  type MonitorOptions,
  type RequestLike,
} from "../src/index.ts";
import { IngestClient } from "../src/client.ts";
import { sha256Hex } from "../src/crypto.ts";
import { hashIdentifier } from "../src/identity.ts";

const SITE_KEY = `pk_live_${"ab".repeat(12)}`;
const SECRET = "sk_live_test-secret-0123456789";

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

const good = { siteKey: SITE_KEY, secretKey: SECRET, endpoint: "https://in.example.com" };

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
        socket: { remoteAddress: "104.16.0.1" },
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
    expect(sent.map((e) => e.type).filter((t) => t !== "request")).toEqual([
      "auth.login.failure",
      "auth.login.failure",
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
    [{ code: "sw1.nonsense" }, "connection code"],
  ])("%o turns monitoring off and says why; the app still starts", (bad, message) => {
    const onError = vi.fn();
    const m = createMonitor({ ...good, ...bad, onError });
    expect(m.enabled).toBe(false);
    expect(onError.mock.calls[0]?.[0].message).toContain(message);
    const next = vi.fn();
    m.express()(
      { url: "/", headers: {} },
      Object.assign(new EventEmitter(), { statusCode: 200 }),
      next,
    );
    m.fastify()({ addHook: vi.fn() }, {}, next);
    m.auth({ type: "login.failure" });
    expect(next).toHaveBeenCalledTimes(2);
  });

  test("without an error handler the reason goes to the console, once", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const m = createMonitor({ code: "" });
    m.request({ url: "/", headers: {} }, { status: 200, durationMs: 1 });
    m.event("app.error");
    m.next(new Request("https://shop.example/"));
    await m.flush();
    await m.close();
    expect(m.stats()).toEqual({ queued: 0, sent: 0, dropped: 0, failed: 0 });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0]?.[0]).toContain("Monitoring is off");
    warn.mockRestore();
  });

  test("one connection code replaces the three settings", async () => {
    const ingest = fakeIngest();
    const m = createMonitor({ code: connectionCode(good), fetch: ingest.fetch });
    expect(m.enabled).toBe(true);
    m.event("app.error");
    await m.flush();
    expect(ingest.sent[0]?.url).toBe("https://in.example.com/v1/events");
    expect(ingest.sent[0]?.headers.get("x-site-key")).toBe(SITE_KEY);
  });

  test("allows plain http to a local ingest for development", () => {
    expect(createMonitor({ ...good, endpoint: "http://127.0.0.1:8788" }).enabled).toBe(true);
  });
});

describe("whose request it was", () => {
  const seen = async (req: RequestLike, extra: Partial<MonitorOptions> = {}) => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest, extra);
    m.request(req, { status: 200, durationMs: 1 });
    await m.flush();
    return events(ingest.sent[0] as Sent)[0]?.ip;
  };
  const forged = { "cf-connecting-ip": "8.8.8.8", "x-forwarded-for": "8.8.4.4" };

  test("forged headers on a direct connection change nothing", async () => {
    const socket = { remoteAddress: "203.0.113.7" };
    expect(await seen({ url: "/", headers: forged, socket, ip: "203.0.113.7" })).toBe(
      "203.0.113.7",
    );
  });

  test("Express's own answer is used when it was told to trust a proxy", async () => {
    const socket = { remoteAddress: "127.0.0.1" };
    expect(
      await seen({ url: "/", headers: forged, socket, ip: "198.51.100.4", ips: ["198.51.100.4"] }),
    ).toBe("198.51.100.4");
  });

  test("behind Cloudflare its header counts", async () => {
    const socket = { remoteAddress: "104.16.1.1" };
    expect(await seen({ url: "/", headers: forged, socket })).toBe("8.8.8.8");
  });

  test("a country header counts only when Cloudflare sent it", async () => {
    const country = async (remoteAddress: string) => {
      const ingest = fakeIngest();
      const m = monitorWith(ingest);
      m.request(
        { url: "/", headers: { "cf-ipcountry": "TR" }, socket: { remoteAddress } },
        { status: 200, durationMs: 1 },
      );
      await m.flush();
      return events(ingest.sent[0] as Sent)[0]?.country;
    };
    expect(await country("104.16.1.1")).toBe("TR");
    expect(await country("203.0.113.7")).toBeUndefined();
  });

  test("your own function decides for unusual setups", async () => {
    expect(
      await seen(
        { url: "/", headers: { "fastly-client-ip": "192.0.2.8" } },
        { clientIp: (r) => String((r.headers as Record<string, string>)["fastly-client-ip"]) },
      ),
    ).toBe("192.0.2.8");
  });
});

describe("what a request says", () => {
  const report = async (req: RequestLike, times = 1, extra: Partial<MonitorOptions> = {}) => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest, extra);
    for (let i = 0; i < times; i++)
      m.request(req, { status: 200, durationMs: 1, contentType: "text/html" });
    await m.flush();
    return events(ingest.sent[0] as Sent);
  };

  test("repeats of a routine page are one event with a count", async () => {
    const all = await report({ url: "/menu?table=4", headers: {}, ip: "203.0.113.7" }, 5);
    expect(all).toHaveLength(1);
    expect(all[0]).toMatchObject({ path: "/menu", count: 5, contentType: "text/html" });
    expect(all[0]?.query).toBeUndefined();
  });

  test("an attack is kept whole, dots and all", async () => {
    const all = await report({ url: "/a/../../etc/passwd?f=..%2f..%2f", headers: {} }, 2);
    expect(all).toHaveLength(2);
    expect(all[0]).toMatchObject({ path: "/a/../../etc/passwd", query: "f=..%2f..%2f" });
  });

  test.each([
    ["https://shop.example/menu?x=1#top", "/menu"],
    ["/menu#top?x", "/menu"],
    ["https://shop.example", "/"],
    ["//double/slash", "//double/slash"],
  ])("%s is %s", async (url, path) => {
    expect((await report({ url, headers: {} }))[0]?.path).toBe(path);
  });

  test("your own login page is marked as one", async () => {
    const [e] = await report({ url: "/Members/Enter/?x=1", headers: {} }, 1, {
      loginPaths: ["/members/enter"],
    });
    expect(e?.loginPage).toBe(true);
  });
});

describe("framework adapters", () => {
  test("Express: records status, duration and size when the response finishes", async () => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest);
    const res = Object.assign(new EventEmitter(), {
      statusCode: 404,
      getHeader: (n: string) =>
        ({ "content-length": "512", "content-type": "text/html; charset=utf-8" })[n],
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
      contentType: "text/html",
    });
    expect(all[0]?.durationMs).toBeGreaterThanOrEqual(0);
  });

  test("Fastify: onResponse hook", async () => {
    const ingest = fakeIngest();
    const m = monitorWith(ingest);
    type Hook = (req: unknown, reply: unknown) => Promise<void>;
    const hooks: Record<string, Hook> = {};
    const done = vi.fn();
    m.fastify()({ addHook: (name, fn) => (hooks[name] = fn as Hook) }, {}, done);
    expect(done).toHaveBeenCalled();
    await hooks.onResponse?.(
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

  test("Next.js: one page view's requests go as one report, an attack at once", async () => {
    vi.useFakeTimers();
    const ingest = fakeIngest();
    const m = monitorWith(ingest);
    const waits: Promise<unknown>[] = [];
    const event = { waitUntil: (p: Promise<unknown>) => void waits.push(p) };
    const headers = { "x-forwarded-for": "203.0.113.2", "cf-connecting-ip": "8.8.8.8" };
    const visit = (path: string) =>
      m.next(new Request(`https://shop.example${path}`, { headers }), event);
    for (const path of ["/menu?page=2", "/menu?page=3", "/api/dishes"])
      expect(visit(path)).toBeUndefined();
    await vi.advanceTimersByTimeAsync(NEXT_WAIT_MS);
    await Promise.all(waits);
    vi.useRealTimers();
    expect(ingest.sent).toHaveLength(1);
    expect(events(ingest.sent[0] as Sent)).toMatchObject([
      { type: "request", path: "/menu", ip: "203.0.113.2", count: 2 },
      { path: "/api/dishes", count: 1 },
    ]);
    // What happened isn't known yet, so nothing is claimed about it.
    expect(events(ingest.sent[0] as Sent)[0]?.status).toBeUndefined();

    visit("/menu?id=1'&email=a@b.c");
    await waits.at(-1);
    expect(events(ingest.sent[1] as Sent)[0]?.query).toBe("id=1%27&email=[REDACTED]");
    m.next(new Request("https://shop.example/"));
    await m.flush();
  });

  test("serverless: the host waits until the report is sent, and no longer", async () => {
    vi.useFakeTimers();
    const ingest = fakeIngest();
    const m = monitorWith(ingest, { flushIntervalMs: 3_600_000 });
    const waits: Promise<unknown>[] = [];
    const context = { get: () => ({ waitUntil: (p: Promise<unknown>) => void waits.push(p) }) };
    vi.stubGlobal(Symbol.for("@vercel/request-context") as never, context);
    const visit = (url: string, statusCode: number) => {
      const res = Object.assign(new EventEmitter(), { statusCode });
      m.express()({ url, headers: {} }, res, () => undefined);
      return res;
    };
    let settled = 0;
    const page = visit("/menu", 200);
    void waits[0]?.then(() => (settled += 1));
    expect(waits).toHaveLength(1);
    page.emit("finish");
    await vi.advanceTimersByTimeAsync(NEXT_WAIT_MS - 10);
    expect([ingest.sent.length, settled]).toEqual([0, 0]);
    await vi.advanceTimersByTimeAsync(20);
    await waits[0];
    expect(ingest.sent).toHaveLength(1);

    visit("/wp-login.php", 404).emit("close");
    await vi.advanceTimersByTimeAsync(0);
    await waits[1];
    expect(ingest.sent).toHaveLength(2);
    vi.unstubAllGlobals();
    vi.useRealTimers();

    // Fastify, with the host's function passed in.
    const own = vi.fn();
    const f = monitorWith(ingest, { waitUntil: own });
    const hooks: Record<string, (req: unknown, reply: unknown) => Promise<unknown>> = {};
    f.fastify()(
      { addHook: (name: string, fn: never) => (hooks[name] = fn) } as never,
      {},
      () => undefined,
    );
    const request = { url: "/x", headers: {} };
    await hooks.onRequest?.(request, {});
    await hooks.onResponse?.(request, { statusCode: 500 });
    await own.mock.calls[0]?.[0];
    expect(ingest.sent).toHaveLength(3);
  });

  test("Vercel's country header counts on Vercel only", async () => {
    const country = async () => {
      const ingest = fakeIngest();
      const m = monitorWith(ingest);
      m.next(new Request("https://x.example/?a='", { headers: { "x-vercel-ip-country": "BD" } }));
      await m.flush();
      return events(ingest.sent[0] as Sent)[0]?.country;
    };
    expect(await country()).toBeUndefined();
    vi.stubEnv("VERCEL", "1");
    expect(await country()).toBe("BD");
    vi.unstubAllEnvs();
  });

  test("the ownership check is answered in every framework, and nothing else is touched", async () => {
    const verifyToken = "0123456789abcdef0123456789abcdef";
    const m = createMonitor({ code: connectionCode({ ...good, verifyToken }), fetch: vi.fn() });
    const headers: Record<string, string> = {};
    const end = vi.fn();
    const res = Object.assign(new EventEmitter(), {
      statusCode: 200,
      setHeader: (k: string, v: string) => (headers[k] = v),
      end,
    });
    const next = vi.fn();
    m.express()({ url: `${VERIFY_PATH}?x=1`, headers: {} }, res, next);
    expect(end).toHaveBeenCalledWith(verifyToken);
    expect(headers["content-type"]).toContain("text/plain");
    expect(next).not.toHaveBeenCalled();
    m.express()({ url: `${VERIFY_PATH}/x`, headers: {} }, res, next);
    expect(next).toHaveBeenCalledTimes(1);

    const answer = m.next(new Request(`https://x.example${VERIFY_PATH}`));
    expect(await answer?.text()).toBe(verifyToken);

    const hooks: Record<string, (req: unknown, reply: unknown) => Promise<unknown>> = {};
    m.fastify()(
      { addHook: (name: string, fn: never) => (hooks[name] = fn) } as never,
      {},
      () => undefined,
    );
    const send = vi.fn();
    await hooks.onRequest?.({ url: VERIFY_PATH, headers: {} }, { header: vi.fn(), send });
    expect(send).toHaveBeenCalledWith(verifyToken);
    await hooks.onRequest?.({ url: "/", headers: {} }, { header: vi.fn(), send });
    expect(send).toHaveBeenCalledTimes(1);

    const plain = createMonitor({ code: connectionCode(good), fetch: vi.fn() });
    expect(plain.next(new Request(`https://x.example${VERIFY_PATH}`))).toBeUndefined();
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
