import { EventEmitter } from "node:events";
import { afterEach, describe, expect, test, vi } from "vitest";
import { createMonitor } from "../src/index.ts";
import { BlockGuard, blockedBy, inCidr, parseLists, type Lists } from "../src/blocklist.ts";

afterEach(() => vi.restoreAllMocks());

const SITE_KEY = `pk_live_${"ab".repeat(12)}`;
const SECRET = "sk_live_test-secret-0123456789";
const ENDPOINT = "https://in.example.com";

describe("list parsing and matching", () => {
  test("keeps only well-formed allow and block entries", () => {
    const lists = parseLists({
      entries: [
        { kind: "block", match: "ip", value: "203.0.113.9", expiresAt: null },
        { kind: "allow", match: "cidr", value: "10.0.0.0/8" },
        { kind: "block", match: "nonsense", value: "x" },
        { kind: "other", match: "ip", value: "y" },
        { kind: "block", match: "ip" },
        "junk",
      ],
    });
    expect(lists.block).toHaveLength(1);
    expect(lists.allow).toHaveLength(1);
    expect(parseLists(null)).toEqual({ allow: [], block: [] });
  });

  test("inCidr handles IPv4 and IPv6", () => {
    expect(inCidr("203.0.113.9", "203.0.113.0/24")).toBe(true);
    expect(inCidr("203.0.114.9", "203.0.113.0/24")).toBe(false);
    expect(inCidr("2001:db8::1", "2001:db8::/32")).toBe(true);
    expect(inCidr("2001:dba::1", "2001:db8::/32")).toBe(false);
    expect(inCidr("not-an-ip", "203.0.113.0/24")).toBe(false);
  });

  test("a block entry turns an address away; an allow entry overrides it", () => {
    const now = Date.now();
    const lists: Lists = {
      block: [
        { match: "cidr", value: "203.0.113.0/24" },
        { match: "user_agent", value: "evilbot" },
      ],
      allow: [{ match: "ip", value: "203.0.113.5" }],
    };
    expect(blockedBy({ ip: "203.0.113.9" }, lists, now)).toBe(true);
    expect(blockedBy({ ip: "203.0.113.5" }, lists, now)).toBe(false); // allow wins
    expect(blockedBy({ ip: "198.51.100.1" }, lists, now)).toBe(false);
    expect(blockedBy({ ua: "Mozilla EvilBot/1.0" }, lists, now)).toBe(true);
    // An expired block doesn't bite; an ASN/country entry never matches a bare IP.
    expect(
      blockedBy(
        { ip: "203.0.113.9" },
        { block: [{ match: "ip", value: "203.0.113.9", expiresAt: now - 1 }], allow: [] },
        now,
      ),
    ).toBe(false);
    expect(
      blockedBy(
        { ip: "203.0.113.9" },
        { block: [{ match: "country", value: "GB" }], allow: [] },
        now,
      ),
    ).toBe(false);
  });
});

describe("BlockGuard fails open", () => {
  test("allows everything until the list has loaded, then blocks", async () => {
    const guard = new BlockGuard(async () => ({
      block: [{ match: "ip", value: "203.0.113.9" }],
      allow: [],
    }));
    // Before the first load resolves, nothing is blocked.
    expect(guard.blocked({ ip: "203.0.113.9" })).toBe(false);
    await vi.waitFor(() => expect(guard.blocked({ ip: "203.0.113.9" })).toBe(true));
    expect(guard.blocked({ ip: "198.51.100.1" })).toBe(false);
  });

  test("a load that fails or throws never blocks and never throws", async () => {
    const onError = vi.fn();
    const guard = new BlockGuard(async () => {
      throw new Error("ingest down");
    }, onError);
    await vi.waitFor(() => expect(onError).toHaveBeenCalled());
    expect(guard.blocked({ ip: "203.0.113.9" })).toBe(false);

    const nullGuard = new BlockGuard(async () => null);
    await new Promise((r) => setTimeout(r, 5));
    expect(nullGuard.blocked({ ip: "203.0.113.9" })).toBe(false);
  });
});

/** An ingest stand-in that serves a block list and records uploads. */
function fakeIngest(entries: object[], opts: { blocklistStatus?: number } = {}) {
  const sent: string[] = [];
  const fetch = vi.fn(async (url: string | URL | Request, init: RequestInit = {}) => {
    if (String(url).endsWith("/v1/blocklist")) {
      if (opts.blocklistStatus && opts.blocklistStatus !== 200) {
        return new Response(null, { status: opts.blocklistStatus });
      }
      return Response.json({ entries });
    }
    sent.push(String(init.body));
    return new Response(null, { status: 202 });
  });
  return { sent, fetch: fetch as unknown as typeof fetch };
}

type Res = EventEmitter & {
  statusCode: number;
  body?: string;
  headers: Record<string, string>;
  setHeader(n: string, v: string): void;
  getHeader(n: string): string | undefined;
  end(body?: string): void;
};

/** An Express request whose address is trusted via "trust proxy" (ip + ips). */
const blockedReq = (ip: string) => ({ url: "/", headers: {}, ip, ips: [ip] });

function mockRes(): Res {
  const res = new EventEmitter() as Res;
  res.statusCode = 200;
  res.headers = {};
  res.setHeader = (n, v) => void (res.headers[n.toLowerCase()] = v);
  res.getHeader = (n) => res.headers[n.toLowerCase()];
  res.end = (body) => {
    res.body = body;
    res.emit("finish");
  };
  return res;
}

const blockedMonitor = (entries: object[], opts: { blocklistStatus?: number } = {}) => {
  const ingest = fakeIngest(entries, opts);
  const m = createMonitor({
    siteKey: SITE_KEY,
    secretKey: SECRET,
    endpoint: ENDPOINT,
    fetch: ingest.fetch,
    block: true,
  });
  return { m, ingest };
};

describe("block mode in the adapters", () => {
  test("Express answers 403 for a blocked address and passes others through", async () => {
    const { m } = blockedMonitor([{ kind: "block", match: "ip", value: "203.0.113.9" }]);
    const mw = m.express();
    // Retry until the list has loaded in the background.
    await vi.waitFor(() => {
      const res = mockRes();
      mw(blockedReq("203.0.113.9"), res, vi.fn());
      expect(res.statusCode).toBe(403);
    });

    const blocked = mockRes();
    const next1 = vi.fn();
    mw(blockedReq("203.0.113.9"), blocked, next1);
    expect(blocked.statusCode).toBe(403);
    expect(blocked.body).toBe("Forbidden");
    expect(next1).not.toHaveBeenCalled();

    const allowed = mockRes();
    const next2 = vi.fn();
    mw(blockedReq("198.51.100.1"), allowed, next2);
    expect(next2).toHaveBeenCalledTimes(1);
    expect(allowed.statusCode).toBe(200);
  });

  test("Next.js returns a 403 Response for a blocked address", async () => {
    const { m } = blockedMonitor([{ kind: "block", match: "ip", value: "203.0.113.9" }]);
    await vi.waitFor(async () => {
      const res = m.next(
        new Request("https://shop.example/", { headers: { "x-forwarded-for": "203.0.113.9" } }),
      );
      expect(res?.status).toBe(403);
    });
    const pass = m.next(
      new Request("https://shop.example/", { headers: { "x-forwarded-for": "198.51.100.1" } }),
    );
    expect(pass).toBeUndefined();
  });

  test("a block list that can't be fetched never blocks (fail-open)", async () => {
    const { m, ingest } = blockedMonitor([{ kind: "block", match: "ip", value: "203.0.113.9" }], {
      blocklistStatus: 503,
    });
    await vi.waitFor(() =>
      expect(ingest.fetch).toHaveBeenCalledWith(
        expect.stringContaining("/v1/blocklist"),
        expect.anything(),
      ),
    );
    await new Promise((r) => setTimeout(r, 5));
    const res = mockRes();
    const next = vi.fn();
    m.express()(blockedReq("203.0.113.9"), res, next);
    expect(next).toHaveBeenCalledTimes(1);
    expect(res.statusCode).toBe(200);
  });

  test("with block mode off (the default) nothing is ever fetched or blocked", async () => {
    const ingest = fakeIngest([{ kind: "block", match: "ip", value: "203.0.113.9" }]);
    const m = createMonitor({
      siteKey: SITE_KEY,
      secretKey: SECRET,
      endpoint: ENDPOINT,
      fetch: ingest.fetch,
    });
    const res = mockRes();
    const next = vi.fn();
    m.express()(blockedReq("203.0.113.9"), res, next);
    expect(next).toHaveBeenCalledTimes(1);
    expect(ingest.fetch).not.toHaveBeenCalledWith(
      expect.stringContaining("/v1/blocklist"),
      expect.anything(),
    );
  });
});
