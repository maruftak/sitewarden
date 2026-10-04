import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { exports } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { eventBatchSchema, type ServerEvent } from "@soc/shared";
import { verifySignature } from "../../../apps/ingest/src/lib/signature.ts";
import { resetLocal } from "../src/index.ts";
import { bucketKey, isUrgent, loginPaths, requestEvent } from "../src/events.ts";

interface Sent {
  headers: Headers;
  body: string;
}

let sent: Sent[] = [];
let ingestStatus = 202;
let originStatus = 200;

beforeEach(() => {
  sent = [];
  ingestStatus = 202;
  originStatus = 200;
  resetLocal();
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const req = new Request(input, init);
    if (new URL(req.url).hostname === "in.test") {
      sent.push({ headers: req.headers, body: await req.text() });
      return new Response(null, { status: ingestStatus });
    }
    if (originStatus === 0) throw new TypeError("origin down");
    return new Response("origin page", {
      status: originStatus,
      headers: { "content-length": "11", "x-origin": "yes" },
    });
  });
});
afterEach(() => vi.restoreAllMocks());

const CHROME = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140.0 Safari/537.36";

async function visit(
  path: string,
  opts: { method?: string; ua?: string; ip?: string; body?: string } = {},
) {
  return exports.default.fetch(
    new Request(`https://shop.example${path}`, {
      method: opts.method ?? "GET",
      body: opts.body,
      headers: {
        "user-agent": opts.ua ?? CHROME,
        "cf-connecting-ip": opts.ip ?? "203.0.113.20",
      },
    }),
  );
}

/** The connector's real buffer, or a fresh one for tests that drive it directly. */
const stub = (name = "buffer") => env.BUFFER.get(env.BUFFER.idFromName(name));
let n = 0;
const fresh = () => stub(`test-${(n += 1)}`);
const events = () => sent.flatMap((s) => eventBatchSchema.parse(JSON.parse(s.body)).events);

describe("proxying", () => {
  test("returns the origin's response untouched", async () => {
    const res = await visit("/menu");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("origin page");
    expect(res.headers.get("x-origin")).toBe("yes");
  });

  test("an origin failure is the origin's, not ours", async () => {
    originStatus = 0;
    await expect(visit("/")).rejects.toThrow("origin down");
  });

  test("a broken buffer never breaks the page", async () => {
    const res = await exports.default.fetch(
      new Request("https://shop.example/", { headers: { "cf-connecting-ip": "x" } }),
    );
    expect(res.status).toBe(200);
  });
});

describe("buffering and sending", () => {
  test("routine traffic is folded into counts and sent on the alarm, signed", async () => {
    for (let i = 0; i < 30; i++) await visit("/menu?table=4");
    await runDurableObjectAlarm(stub());
    expect(sent.length).toBeGreaterThanOrEqual(1);
    const all = events();
    const menu = all.filter((e) => e.path === "/menu");
    expect(menu.reduce((n, e) => n + (e.count ?? 1), 0)).toBeGreaterThanOrEqual(25);
    expect(menu.every((e) => e.query === undefined)).toBe(true);
    const s = sent[0] as Sent;
    expect(s.headers.get("x-source")).toBe("edge");
    const key = Array.from(
      new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(env.SECRET_KEY)),
      ),
      (b) => b.toString(16).padStart(2, "0"),
    ).join("");
    expect(
      await verifySignature(
        key,
        s.headers.get("x-timestamp") ?? "",
        s.headers.get("x-signature") ?? "",
        s.body,
        Date.now(),
      ),
    ).toEqual({ ok: true });
  });

  test("suspicious requests are sent promptly, one by one, with the query redacted", async () => {
    const b = fresh();
    await runInDurableObject(b, async (instance) => {
      await instance.add([
        requestEvent(
          new Request("https://shop.example/login?user=a&password=x' OR 1=1--", {
            method: "POST",
            headers: { "cf-connecting-ip": "198.51.100.66", "user-agent": "sqlmap/1.8" },
          }),
          new Response(null, { status: 401 }),
          Date.now(),
        ),
      ]);
    });
    const [e] = events();
    expect(e).toMatchObject({ method: "POST", path: "/login", status: 401, ip: "198.51.100.66" });
    expect(e?.query).toContain("password=[REDACTED]");
    expect(e?.count).toBeUndefined();
  });

  test("undeliverable events are kept for the next attempt", async () => {
    const b = fresh();
    ingestStatus = 503;
    await runInDurableObject(b, async (instance) => {
      await instance.add([{ type: "request", ts: Date.now(), ip: "x", path: "/", status: 500 }]);
      expect((await instance.stats()).held).toBe(1);
    });
    ingestStatus = 202;
    await runDurableObjectAlarm(b);
    expect(events().filter((e) => e.status === 500)).toHaveLength(2);
    await runInDurableObject(b, async (instance) => {
      expect(await instance.stats()).toEqual({ held: 0, buckets: 0 });
    });
  });

  test("rejections (4xx) are not retried forever", async () => {
    const b = fresh();
    ingestStatus = 401;
    await runInDurableObject(b, async (instance) => {
      await instance.add([{ type: "auth.login.failure", ts: Date.now(), ip: "x" }]);
      expect((await instance.stats()).held).toBe(0);
    });
  });
});

describe("snippet beacons on the site's own domain", () => {
  test("are relayed as page views and never reach the origin", async () => {
    const origin = vi.mocked(globalThis.fetch);
    const res = await visit("/_soc/collect", {
      method: "POST",
      body: JSON.stringify({
        k: "ignored",
        p: "/menu?x=1",
        r: "https://news.example/",
        sw: 390,
        sh: 844,
        wd: false,
      }),
    });
    expect(res.status).toBe(202);
    expect(
      origin.mock.calls.some(([u]) =>
        String(u instanceof Request ? u.url : u).includes("shop.example"),
      ),
    ).toBe(false);
    resetLocal();
  });

  test.each([
    ["GET", undefined, 405],
    ["POST", "{nope", 400],
    ["POST", "x".repeat(3000), 413],
  ])("%s with a bad body -> %i", async (method, body, status) => {
    expect((await visit("/_soc/collect", { method, body })).status).toBe(status);
  });

  test("page views are held and sent with the next flush", async () => {
    const b = fresh();
    await runInDurableObject(b, async (instance) => {
      await instance.add([
        {
          type: "pageview",
          ts: Date.now(),
          ip: "203.0.113.1",
          path: "/menu",
          referrer: "https://news.example/",
        },
      ]);
      expect((await instance.stats()).held).toBe(1);
    });
    await runDurableObjectAlarm(b);
    expect(events()).toEqual([expect.objectContaining({ type: "pageview", path: "/menu" })]);
  });
});

describe("what counts as urgent", () => {
  const logins = loginPaths(" /wp-login.php , /admin ,nope");
  const ev = (over: Partial<ServerEvent>): ServerEvent => ({
    type: "request",
    ts: 1,
    ip: "x",
    method: "GET",
    path: "/",
    status: 200,
    ...over,
  });

  test.each([
    [{ status: 404 }, true],
    [{ method: "POST" }, true],
    [{ path: "/wp-login.php" }, true],
    [{ path: "/admin/users" }, true],
    [{ query: "id=1%27%20OR%201=1" }, true],
    [{ query: "file=../../etc/passwd" }, true],
    [{ query: "bad=%E0%A4%A" }, false],
    [{ ua: "Nuclei - Open-source project" }, true],
    [{ path: "/administrator" }, false],
    [{ query: "page=2&sort=price" }, false],
    [{ type: "auth.login.success" }, true],
    [{ type: "pageview" }, false],
  ] as const)("%o -> %s", (over, urgent) => {
    expect(isUrgent(ev(over as Partial<ServerEvent>), logins)).toBe(urgent);
  });

  test("login paths ignore entries that aren't paths", () => {
    expect(logins).toEqual(["/wp-login.php", "/admin"]);
    expect(loginPaths(undefined)).toEqual([]);
  });

  test("bucket keys separate visitors, pages and outcomes", () => {
    expect(bucketKey(ev({ ip: "a" }))).not.toBe(bucketKey(ev({ ip: "b" })));
    expect(bucketKey(ev({}))).toBe(bucketKey(ev({ query: "x=1" })));
  });
});

describe("edge cases", () => {
  test("Cloudflare geo is forwarded; odd values are dropped", async () => {
    const withCf = (cf: Record<string, unknown>) =>
      requestEvent(
        new Request("https://shop.example/", { cf } as RequestInit),
        new Response("x"),
        Date.now(),
      );
    expect(withCf({ country: "TR", asn: 9121 })).toMatchObject({ country: "TR", asn: 9121 });
    expect(withCf({ country: "Turkey", asn: "9121" })).toMatchObject({
      country: undefined,
      asn: undefined,
    });
    const bare = requestEvent(
      new Request("https://shop.example/x"),
      new Response(null),
      Date.now(),
    );
    expect(bare).toMatchObject({
      ip: "unknown",
      ua: undefined,
      bytes: undefined,
      query: undefined,
    });
  });

  test("a network error to ingest keeps the events", async () => {
    vi.mocked(globalThis.fetch).mockRejectedValue(new TypeError("offline"));
    const b = fresh();
    await runInDurableObject(b, async (instance) => {
      await instance.add([{ type: "app.error", ts: Date.now(), ip: "x" }]);
      expect((await instance.stats()).held).toBe(1);
    });
  });

  test("too many distinct buckets flushes early; the held list is bounded", async () => {
    const b = fresh();
    await runInDurableObject(b, async (instance) => {
      const many: ServerEvent[] = Array.from({ length: 2_000 }, (_, i) => ({
        type: "request",
        ts: 1,
        ip: `10.0.${i >> 8}.${i & 255}`,
        method: "GET",
        path: "/",
        status: 200,
      }));
      await instance.add(many);
      expect((await instance.stats()).buckets).toBe(0);
    });
    expect(events().length).toBe(2_000);

    ingestStatus = 503;
    const c = fresh();
    await runInDurableObject(c, async (instance) => {
      const views: ServerEvent[] = Array.from({ length: 5_010 }, () => ({
        type: "pageview",
        ts: 1,
        ip: "x",
      }));
      await instance.add(views);
      expect((await instance.stats()).held).toBe(5_000);
    });
  });

  test("a nonsense FLUSH_MINUTES falls back to five minutes", async () => {
    const b = fresh();
    await runInDurableObject(b, async (instance, state) => {
      (instance as unknown as { env: { FLUSH_MINUTES: string } }).env.FLUSH_MINUTES = "0";
      await instance.add([{ type: "pageview", ts: 1, ip: "x" }]);
      const at = (await state.storage.getAlarm()) ?? 0;
      expect(at - Date.now()).toBeGreaterThan(4 * 60_000);
    });
  });

  test("beacon numbers out of range are ignored", async () => {
    const res = await visit("/_soc/collect", {
      method: "POST",
      body: JSON.stringify({ p: 5, sw: -1, sh: 1.5, r: 7, wd: "yes" }),
    });
    expect(res.status).toBe(202);
    resetLocal();
  });
});
