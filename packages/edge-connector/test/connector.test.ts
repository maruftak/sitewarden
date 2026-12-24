import {
  createExecutionContext,
  env,
  runDurableObjectAlarm,
  runInDurableObject,
  waitOnExecutionContext,
} from "cloudflare:test";
import { exports } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import {
  bucketKey,
  connectionCode,
  eventBatchSchema,
  Folder,
  VERIFY_PATH,
  type ServerEvent,
} from "@soc/shared";
import { verifySignature } from "../../../apps/ingest/src/lib/signature.ts";
import worker, * as main from "../src/index.ts";
import type { Env } from "../src/index.ts";
import { STATUS_PATH } from "../src/paths.ts";
import { resetStatus } from "../src/status.ts";
import { resetLocal, WAIT_MS } from "../src/local.ts";
import { isUrgent, loginPaths, requestEvent } from "../src/events.ts";
import { checkConnection, siteOf } from "../src/send.ts";
import { TEST_SITE } from "./site.ts";

interface Sent {
  headers: Headers;
  body: string;
}

let sent: Sent[] = [];
let ingestStatus = 202;
let originStatus = 200;

beforeEach(() => {
  Object.assign(WAIT_MS, { urgent: 1, routine: 1, direct: 1 });
  resetStatus();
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
const buffers = env.BUFFER as NonNullable<Env["BUFFER"]>;
const stub = (name = "buffer") => buffers.get(buffers.idFromName(name));
let n = 0;
const fresh = () => stub(`test-${(n += 1)}`);
/** A buffer that has already sent its first events, so routine ones wait. */
async function warm() {
  const b = fresh();
  await runInDurableObject(b, (instance) => {
    (instance as unknown as { fresh: boolean }).fresh = false;
  });
  return b;
}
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
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(TEST_SITE.secretKey)),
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

describe("nothing is left behind", () => {
  const arrived = () => events().map((e) => e.path);

  /** One visitor, then silence: no later request to push the batch along. */
  async function loneVisit(path: string, e: Partial<Env> = {}, init: RequestInit = {}) {
    const c = createExecutionContext();
    const res = await worker.fetch(
      new Request(`https://shop.example${path}`, {
        ...init,
        headers: { "cf-connecting-ip": "203.0.113.20", "user-agent": CHROME },
      }) as Request<unknown, IncomingRequestCfProperties>,
      { ...env, ...e } as Env,
      c,
    );
    await waitOnExecutionContext(c);
    return res;
  }

  test("the only visitor of a quiet hour is reported", async () => {
    await loneVisit("/lonely");
    await runDurableObjectAlarm(stub());
    expect(arrived()).toContain("/lonely");
  });

  test("the very first visit is sent at once, so setup can be confirmed", async () => {
    const b = fresh();
    const visitEvent: ServerEvent = {
      type: "request",
      ts: Date.now(),
      ip: "x",
      path: "/first",
      status: 200,
    };
    await runInDurableObject(b, async (instance) => {
      await instance.add([visitEvent]);
      expect(arrived()).toEqual(["/first"]);
      await instance.add([{ ...visitEvent, path: "/second" }]);
      expect(arrived()).toEqual(["/first"]);
    });
  });

  test("without a buffer the isolate folds and sends by itself", async () => {
    const c = createExecutionContext();
    const e = { ...env, BUFFER: undefined } as Env;
    for (const path of ["/menu", "/menu", "/.env"]) {
      await worker.fetch(
        new Request(`https://shop.example${path}`, {
          headers: { "cf-connecting-ip": "203.0.113.20", "user-agent": CHROME },
        }) as Request<unknown, IncomingRequestCfProperties>,
        e,
        c,
      );
    }
    await waitOnExecutionContext(c);
    const total = events().reduce((sum, x) => sum + (x.count ?? 1), 0);
    expect(total).toBe(3);
    // Undeliverable events wait for the next visitor.
    ingestStatus = 503;
    await loneVisit("/later", { BUFFER: undefined });
    ingestStatus = 202;
    sent = [];
    await loneVisit("/again", { BUFFER: undefined });
    expect(arrived().sort()).toEqual(["/again", "/later"]);
  });

  test("a buffer that refuses calls loses nothing either", async () => {
    const broken = {
      idFromName: () => "x",
      get: () => ({ add: async () => Promise.reject(new Error("over limit")) }),
    };
    await loneVisit("/one", { BUFFER: broken as unknown as Env["BUFFER"] });
    await loneVisit("/two", { BUFFER: undefined });
    expect(arrived().sort()).toEqual(["/one", "/two"]);
  });

  test("a flood of ordinary requests doesn't wait for the routine send", async () => {
    const b = await warm();
    await runInDurableObject(b, async (instance) => {
      const page: ServerEvent = {
        type: "request",
        ts: Date.now(),
        ip: "203.0.113.66",
        path: "/",
        status: 200,
      };
      await instance.add(Array.from({ length: 150 }, () => page));
      expect(sent).toHaveLength(0);
      await instance.add(Array.from({ length: 60 }, () => page));
      expect(events()[0]).toMatchObject({ ip: "203.0.113.66", count: 210 });
    });
  });
});

describe("folding", () => {
  test("keeps when the first request came and how long the rest took", () => {
    const f = new Folder();
    const page: ServerEvent = {
      type: "request",
      ts: 1_000,
      ip: "x",
      path: "/",
      status: 200,
      query: "a=1",
    };
    for (const ts of [1_000, 61_000, 31_000]) f.add({ ...page, ts });
    f.add({ ...page, ts: 90_000, path: "/other" });
    expect(f.size).toBe(2);
    expect(f.drain()).toEqual([
      expect.objectContaining({ path: "/", ts: 1_000, spanMs: 60_000, count: 3, query: undefined }),
      expect.objectContaining({ path: "/other", ts: 90_000, count: 1 }),
    ]);
    expect(f.drain()).toEqual([]);
  });
});

describe("what an event says", () => {
  const eventFor = (path: string, contentType: string | null = "text/html; charset=utf-8") =>
    requestEvent(
      new Request(`https://shop.example${path}`),
      new Response("x", contentType ? { headers: { "content-type": contentType } } : {}),
      0,
      0,
      ["/wp-login.php", "/admin"],
    );

  test("the media type, without its parameters", () => {
    expect(eventFor("/").contentType).toBe("text/html");
    expect(eventFor("/.env", "text/plain").contentType).toBe("text/plain");
  });

  test("whether it was one of the login pages, exactly", () => {
    expect(eventFor("/wp-login.php").loginPage).toBe(true);
    expect(eventFor("/Admin/").loginPage).toBe(true);
    expect(eventFor("/admin/settings").loginPage).toBeUndefined();
    expect(eventFor("/").loginPage).toBeUndefined();
  });
});

describe("the status page", () => {
  const ask = async (key: string) => visit(`${STATUS_PATH}?key=${key}`);

  test("tells whoever knows the public key whether the connection works", async () => {
    vi.mocked(globalThis.fetch).mockImplementation(async () => Response.json({ entries: [] }));
    const res = await ask(TEST_SITE.siteKey);
    expect(await res.json()).toMatchObject({
      connector: "sitewarden-cloudflare",
      connection: "ok",
      buffered: true,
      blocking: false,
    });
    expect(res.headers.get("cache-control")).toBe("no-store");
  });

  test.each([
    [401, { error: "bad_signature" }, "bad_signature"],
    [500, "oops", "status_500"],
  ])("%i from us is passed on in a word", async (status, body, said) => {
    vi.mocked(globalThis.fetch).mockImplementation(async () => Response.json(body, { status }));
    expect(
      ((await (await ask(TEST_SITE.siteKey)).json()) as { connection: string }).connection,
    ).toBe(said);
  });

  test("anyone else gets the site's own page", async () => {
    expect(await (await ask("pk_live_guess")).text()).toBe("origin page");
  });

  test("an unreachable service", async () => {
    vi.mocked(globalThis.fetch).mockRejectedValue(new TypeError("offline"));
    expect(await checkConnection(TEST_SITE)).toBe("unreachable");
  });
});

test("the main file exports handlers only: Cloudflare refuses to start anything else", () => {
  expect(Object.keys(main).sort()).toEqual(["EventBuffer", "default"]);
});

describe("the connection code", () => {
  const askWith = async (path: string, code: string | undefined) => {
    const c = createExecutionContext();
    const res = await worker.fetch(
      new Request(`https://shop.example${path}`) as Request<unknown, IncomingRequestCfProperties>,
      { ...env, BLOCK_MODE: "on", SITEWARDEN_CODE: code } as Env,
      c,
    );
    await waitOnExecutionContext(c);
    return res;
  };

  test.each([undefined, "", "paste your code here"])(
    "without a valid one (%j) the site works, nothing is sent, and the status page says why",
    async (code) => {
      vi.spyOn(console, "warn").mockImplementation(() => {});
      expect(await (await askWith("/?id=1'", code)).text()).toBe("origin page");
      expect(sent).toHaveLength(0);
      const status = (await (await askWith(STATUS_PATH, code)).json()) as { connection: string };
      expect(status.connection).toBe("no_code");
      expect(await (await askWith(VERIFY_PATH, code)).text()).toBe("origin page");
    },
  );

  test("a bad one is complained about once, not for every visitor", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    for (let i = 0; i < 3; i++) expect(siteOf({ SITEWARDEN_CODE: "sw1.half" })).toBeNull();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(siteOf({ SITEWARDEN_CODE: ` ${connectionCode(TEST_SITE)}\n` })).toEqual(TEST_SITE);
  });

  test("answers the ownership check, so nobody has to edit DNS", async () => {
    const proof = await askWith(VERIFY_PATH, connectionCode(TEST_SITE));
    expect(await proof.text()).toBe(TEST_SITE.verifyToken);
    expect(proof.headers.get("cache-control")).toBe("no-store");
    const old = connectionCode({ ...TEST_SITE, verifyToken: undefined });
    expect(await (await askWith(VERIFY_PATH, old)).text()).toBe("origin page");
  });
});

describe("snippet beacons on the site's own domain", () => {
  test("are relayed as page views and never reach the origin", async () => {
    const origin = vi.mocked(globalThis.fetch);
    const res = await visit("/_sitewarden/collect", {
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
    expect((await visit("/_sitewarden/collect", { method, body })).status).toBe(status);
  });

  test("page views are held and sent with the next flush", async () => {
    const b = await warm();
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
    [{ query: "id=1+OR+1=1" }, true],
    [{ path: "/item/1%27%20or%201=1" }, true],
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
    const b = await warm();
    await runInDurableObject(b, async (instance, state) => {
      (instance as unknown as { env: { FLUSH_MINUTES: string } }).env.FLUSH_MINUTES = "0";
      await instance.add([{ type: "pageview", ts: 1, ip: "x" }]);
      const at = (await state.storage.getAlarm()) ?? 0;
      expect(at - Date.now()).toBeGreaterThan(4 * 60_000);
    });
  });

  test("beacon numbers out of range are ignored", async () => {
    const res = await visit("/_sitewarden/collect", {
      method: "POST",
      body: JSON.stringify({ p: 5, sw: -1, sh: 1.5, r: 7, wd: "yes" }),
    });
    expect(res.status).toBe(202);
    resetLocal();
  });
});
