import { createExecutionContext, env, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { verifySignature } from "../../../apps/ingest/src/lib/signature.ts";
import { fetchLists, REFRESH_MS, resetLists, shouldBlock } from "../src/blocklist.ts";
import worker, { type Env } from "../src/index.ts";
import { resetLocal, WAIT_MS } from "../src/local.ts";

interface Entry {
  kind: string;
  match: string;
  value: unknown;
  expiresAt?: number | null;
}

let entries: Entry[] = [];
let listStatus = 200;
let listCalls: Request[] = [];
let originCalls = 0;

const cfg = { ingestUrl: "https://in.test/", siteKey: env.SITE_KEY, secretKey: env.SECRET_KEY };

beforeEach(async () => {
  await caches.default.delete(`https://sitewarden.internal/lists/${env.SITE_KEY}`);
  Object.assign(WAIT_MS, { urgent: 1, routine: 1, direct: 1 });
  entries = [];
  listStatus = 200;
  listCalls = [];
  originCalls = 0;
  resetLists();
  resetLocal();
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const req = new Request(input, init);
    const url = new URL(req.url);
    if (url.hostname === "in.test" && url.pathname === "/v1/blocklist") {
      listCalls.push(req);
      if (listStatus !== 200) return new Response(null, { status: listStatus });
      return Response.json({ entries });
    }
    if (url.hostname === "in.test") return new Response(null, { status: 202 });
    originCalls += 1;
    return new Response("origin page");
  });
});
afterEach(() => vi.restoreAllMocks());

const ctx = () => createExecutionContext();

async function visit(ip: string, mode = "on", headers: Record<string, string> = {}) {
  const c = ctx();
  const res = await worker.fetch(
    new Request("https://shop.example/menu", {
      headers: { "cf-connecting-ip": ip, "user-agent": "Mozilla/5.0", ...headers },
    }) as Request<unknown, IncomingRequestCfProperties>,
    { ...env, BLOCK_MODE: mode } as Env,
    c,
  );
  await waitOnExecutionContext(c);
  return res;
}

describe("block mode", () => {
  test("blocked sources get a 403 once the lists have loaded; others reach the site", async () => {
    entries = [{ kind: "block", match: "ip", value: "203.0.113.9", expiresAt: null }];
    // The first request never waits for the lists: it passes and loads them.
    expect((await visit("203.0.113.9")).status).toBe(200);
    const refused = await visit("203.0.113.9");
    expect(refused.status).toBe(403);
    expect(await refused.text()).toBe("Access denied.");
    expect(refused.headers.get("cache-control")).toBe("no-store");
    expect((await visit("198.51.100.4")).status).toBe(200);
    expect(originCalls).toBe(2);
    // One signed fetch per minute, over an empty body.
    expect(listCalls).toHaveLength(1);
    const req = listCalls[0] as Request;
    const key = Array.from(
      new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(env.SECRET_KEY)),
      ),
      (b) => b.toString(16).padStart(2, "0"),
    ).join("");
    expect(req.headers.get("x-site-key")).toBe(env.SITE_KEY);
    expect(
      await verifySignature(
        key,
        req.headers.get("x-timestamp") ?? "",
        req.headers.get("x-signature") ?? "",
        "",
        Date.now(),
      ),
    ).toEqual({ ok: true });
  });

  test("allow entries win over blocks", async () => {
    entries = [
      { kind: "block", match: "cidr", value: "203.0.113.0/24" },
      { kind: "allow", match: "ip", value: "203.0.113.7" },
    ];
    await visit("192.0.2.1");
    expect((await visit("203.0.113.7")).status).toBe(200);
    expect((await visit("203.0.113.8")).status).toBe(403);
  });

  test("off by default, and fails open when the lists can't be fetched", async () => {
    entries = [{ kind: "block", match: "ip", value: "203.0.113.9" }];
    await visit("203.0.113.9", "off");
    expect((await visit("203.0.113.9", "off")).status).toBe(200);
    expect(listCalls).toHaveLength(0);

    listStatus = 500;
    await visit("203.0.113.9");
    expect((await visit("203.0.113.9")).status).toBe(200);
  });
});

describe("lists", () => {
  test("malformed entries are dropped, expired ones are ignored", async () => {
    entries = [
      { kind: "block", match: "ip", value: "203.0.113.1", expiresAt: 1 },
      { kind: "block", match: "regex", value: ".*" },
      { kind: "maybe", match: "ip", value: "203.0.113.2" },
      { kind: "block", match: "ip", value: 42 },
      { kind: "block", match: "country", value: "XX" },
    ];
    const lists = await fetchLists(cfg);
    expect(lists?.block.map((e) => e.value)).toEqual(["203.0.113.1", "XX"]);
    const c = ctx();
    await shouldBlock(cfg, c, { ip: "203.0.113.1" });
    await waitOnExecutionContext(c);
    expect(await shouldBlock(cfg, ctx(), { ip: "203.0.113.1" })).toBe(false);
    expect(await shouldBlock(cfg, ctx(), { ip: "198.51.100.1", country: "XX" })).toBe(true);
  });

  test("refreshes once a minute and keeps the last good lists through failures", async () => {
    entries = [{ kind: "block", match: "ip", value: "203.0.113.5" }];
    const t0 = 1_000_000;
    let c = ctx();
    await shouldBlock(cfg, c, { ip: "203.0.113.5" }, t0);
    await waitOnExecutionContext(c);
    expect(await shouldBlock(cfg, ctx(), { ip: "203.0.113.5" }, t0 + 1)).toBe(true);
    expect(listCalls).toHaveLength(1);

    listStatus = 503;
    c = ctx();
    await shouldBlock(cfg, c, { ip: "203.0.113.5" }, t0 + REFRESH_MS);
    await waitOnExecutionContext(c);
    expect(listCalls).toHaveLength(2);
    expect(await shouldBlock(cfg, ctx(), { ip: "203.0.113.5" }, t0 + REFRESH_MS + 1)).toBe(true);
  });

  test("a new isolate starts from the lists another one left nearby", async () => {
    entries = [{ kind: "block", match: "ip", value: "203.0.113.5" }];
    const c = ctx();
    await shouldBlock(cfg, c, { ip: "203.0.113.5" });
    await waitOnExecutionContext(c);
    resetLists();
    listStatus = 503;
    expect(await shouldBlock(cfg, ctx(), { ip: "203.0.113.5" })).toBe(true);
  });

  test("a response that isn't a list is no list", async () => {
    vi.mocked(fetch).mockResolvedValueOnce(Response.json({ nope: true }));
    expect(await fetchLists(cfg)).toBeNull();
    vi.mocked(fetch).mockRejectedValueOnce(new TypeError("offline"));
    expect(await fetchLists(cfg)).toBeNull();
  });
});
