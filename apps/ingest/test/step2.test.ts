import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { createDb } from "@soc/db";
import { ingestConfig } from "../src/config.ts";
import type { Env } from "../src/env.ts";
import { verifyCrawler } from "../src/lib/crawlers.ts";
import { resetMemoryLimits } from "../src/lib/limits.ts";
import { beacon, makeSite, points, send, testEnv, written } from "./harness.ts";

beforeEach(() => {
  points.length = 0;
  resetMemoryLimits();
});
afterEach(() => vi.restoreAllMocks());

const GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

/** Fake DNS-over-HTTPS: PTR and A answers by name. */
function fakeDoh(answers: Record<string, string[]>, opts: { fail?: boolean } = {}) {
  const real = globalThis.fetch;
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = new URL(new Request(input, init).url);
    if (url.hostname !== "cloudflare-dns.com") return real(input, init);
    if (opts.fail) return new Response("down", { status: 503 });
    const name = url.searchParams.get("name") ?? "";
    const type = url.searchParams.get("type") ?? "A";
    const codes: Record<string, number> = { A: 1, AAAA: 28, PTR: 12 };
    const data = answers[`${type}:${name}`];
    if (!data) return Response.json({ Status: 3 });
    return Response.json({
      Status: 0,
      Answer: data.map((d) => ({ name, type: codes[type], data: d })),
    });
  });
}

describe("configuration", () => {
  test.each(["staging", "production"])("refuses the dev mirror and DoH override in %s", (e) => {
    expect(() => ingestConfig({ ...env, ENVIRONMENT: e, DEV_TRAFFIC_MIRROR: "1" } as Env)).toThrow(
      "DEV_TRAFFIC_MIRROR",
    );
    expect(() =>
      ingestConfig({ ...env, ENVIRONMENT: e, DOH_URL: "https://x.test" } as Env),
    ).toThrow("DOH_URL");
    expect(() =>
      ingestConfig({ ...env, ENVIRONMENT: e, TELEGRAM_API_URL: "https://t.test" } as Env),
    ).toThrow("TELEGRAM_API_URL");
    expect(ingestConfig({ ...env, ENVIRONMENT: e } as Env).mirror).toBe(false);
  });

  test("a broken config fails closed with a generic 500", async () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const site = await makeSite();
    const res = await send(
      "/v1/collect",
      { method: "POST", body: JSON.stringify({ k: site.publicKey, p: "/" }) },
      testEnv({ ENVIRONMENT: "nope" }),
    );
    expect(res.status).toBe(500);
    expect(spy).toHaveBeenCalled();
  });
});

describe("local dev mirror", () => {
  test("writes the same fields to D1 only when enabled", async () => {
    const site = await makeSite();
    await beacon(site);
    const store = createDb(env).devTraffic;
    expect(await store.lastSeen(site.siteId)).toEqual([]);

    const mirrored = testEnv({ DEV_TRAFFIC_MIRROR: "1" });
    await send(
      "/v1/collect",
      {
        method: "POST",
        headers: {
          origin: `https://${site.domain}`,
          "user-agent": GOOGLEBOT.replace("Googlebot", "Firefox"),
        },
        body: JSON.stringify({ k: site.publicKey, p: "/a" }),
      },
      mirrored,
    );
    const live = await store.live(site.siteId, 10);
    expect(live).toHaveLength(1);
    expect(live[0]).toMatchObject({ kind: "pageview", path: "/a", source: "snippet" });
  });
});

describe("edge connector relays", () => {
  test("x-source edge, aggregated counts and relayed page views", async () => {
    const site = await makeSite();
    const now = Date.now();
    const res = await send("/v1/events", {
      method: "POST",
      headers: { "x-source": "edge" },
      body: "{}",
    });
    expect(res.status).toBe(401);

    const batch = {
      events: [
        {
          type: "request",
          ts: now,
          ip: "203.0.113.5",
          path: "/",
          status: 200,
          count: 40,
          ua: "Mozilla/5.0 Firefox/130.0",
        },
        {
          type: "pageview",
          ts: now,
          ip: "203.0.113.6",
          path: "/menu",
          ua: "Mozilla/5.0 Firefox/130.0",
          referrer: "https://news.example/a",
          screenWidth: 1280,
          screenHeight: 720,
        },
      ],
    };
    const { signingKeyFromSecret, signBody } = await import("../src/lib/signature.ts");
    const body = JSON.stringify(batch);
    const ts = String(now);
    const sig = await signBody(await signingKeyFromSecret(site.secretKey), ts, body);
    const ok = await send("/v1/events", {
      method: "POST",
      headers: {
        "x-site-key": site.publicKey,
        "x-timestamp": ts,
        "x-signature": sig,
        "x-source": "edge",
      },
      body,
    });
    expect(ok.status).toBe(202);
    const [agg, view] = written();
    // A page someone was served is a visit, so sites without the snippet see theirs.
    expect(agg).toMatchObject({ source: "edge", kind: "page", count: 40 });
    expect(agg?.visitor).toMatch(/^[0-9a-f]{16}$/);
    expect(view).toMatchObject({
      source: "edge",
      kind: "pageview",
      referrer: "news.example",
      bot: "human",
    });
    expect(view?.visitor).toMatch(/^[0-9a-f]{16}$/);
    expect(view?.visitor).not.toBe(agg?.visitor);
  });
});

describe("search-engine verification", () => {
  const ip = "66.249.66.1";
  const ptr = "1.66.249.66.in-addr.arpa";

  test("verified, fake and undecided verdicts", async () => {
    fakeDoh({
      [`PTR:${ptr}`]: ["crawl-66-249-66-1.googlebot.com."],
      "A:crawl-66-249-66-1.googlebot.com": [ip],
      "PTR:9.0.0.10.in-addr.arpa": ["evil.example."],
      "PTR:8.0.0.10.in-addr.arpa": ["crawl.googlebot.com."],
      "A:crawl.googlebot.com": ["66.249.66.99"],
    });
    const domains = ["googlebot.com", "google.com"];
    expect(await verifyCrawler(ip, domains)).toBe("verified");
    expect(await verifyCrawler("10.0.0.9", domains)).toBe("fake");
    expect(await verifyCrawler("10.0.0.8", domains)).toBe("fake");
    expect(await verifyCrawler("10.0.0.7", domains)).toBe("fake");
    expect(await verifyCrawler("not-an-ip", domains)).toBeNull();
    expect(await verifyCrawler(ip, [])).toBeNull();
    vi.restoreAllMocks();
    fakeDoh({}, { fail: true });
    expect(await verifyCrawler(ip, domains)).toBeNull();
  });

  test("first sighting stays claimed; later sightings use the cached verdict", async () => {
    const site = await makeSite();
    const real = "66.249.66.2";
    const fake = "198.51.100.200";
    fakeDoh({
      ["PTR:2.66.249.66.in-addr.arpa"]: ["crawl-66-249-66-2.googlebot.com."],
      "A:crawl-66-249-66-2.googlebot.com": [real],
      ["PTR:200.100.51.198.in-addr.arpa"]: ["host.cheap-vps.example."],
    });
    const send2 = (ip: string) =>
      beacon(site, {}, { "user-agent": GOOGLEBOT, "cf-connecting-ip": ip });
    await send2(real);
    await send2(fake);
    await send2(real);
    await send2(fake);
    expect(written().map((f) => f.bot)).toEqual([
      "search_engine_claimed",
      "search_engine_claimed",
      "search_engine",
      "fake_bot",
    ]);
    expect(written()[2]?.botName).toBe("Googlebot");
  });
});
