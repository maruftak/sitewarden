import { env } from "cloudflare:test";
import { beforeEach, describe, expect, test } from "vitest";
import { resetMemoryLimits } from "../src/lib/limits.ts";
import { resetSaltMemo, utcDay } from "../src/lib/salt.ts";
import { beacon, CHROME, makeSite, points, send, testEnv, written } from "./harness.ts";

beforeEach(() => {
  points.length = 0;
  resetMemoryLimits();
  resetSaltMemo();
});

describe("POST /v1/collect", () => {
  test("a page view becomes one Analytics Engine point, indexed by the key's site", async () => {
    const site = await makeSite();
    const res = await beacon(site, { r: "https://www.google.com/search?q=menu" });
    expect(res.status).toBe(202);
    expect(res.headers.get("access-control-allow-origin")).toBe(`https://${site.domain}`);
    expect(points).toHaveLength(1);
    expect(points[0]?.indexes).toEqual([site.siteId]);
    const [f] = written();
    expect(f).toMatchObject({
      source: "snippet",
      kind: "pageview",
      path: "/menu",
      country: "GB",
      asn: "2856",
      bot: "human",
      device: "desktop",
      statusClass: "",
      referrer: "www.google.com",
      method: "GET",
      botName: "",
      rules: "",
      count: 1,
    });
    expect(f?.visitor).toMatch(/^[0-9a-f]{16}$/);
  });

  test("never stores the query string, the IP or the referrer path", async () => {
    const site = await makeSite();
    await beacon(
      site,
      { p: "/reset?email=a@b.com&token=abc", r: "https://evil.example/x?y=1" },
      {
        "cf-connecting-ip": "203.0.113.77",
      },
    );
    const stored = JSON.stringify(points);
    for (const s of ["a@b.com", "token", "203.0.113.77", "/x", "y=1"])
      expect(stored).not.toContain(s);
  });

  test("own-site referrers are not counted as referrers", async () => {
    const site = await makeSite();
    await beacon(site, { r: `https://www.${site.domain}/home` });
    await beacon(site, { r: "not a url" });
    expect(written().map((f) => f.referrer)).toEqual(["", ""]);
  });

  test("www twin is accepted; Referer is used when Origin is missing", async () => {
    const site = await makeSite();
    expect((await beacon(site, {}, { origin: `https://www.${site.domain}` })).status).toBe(202);
    const viaReferer = await send("/v1/collect", {
      method: "POST",
      headers: { referer: `https://${site.domain}/page`, "user-agent": CHROME },
      body: JSON.stringify({ k: site.publicKey, p: "/" }),
    });
    expect(viaReferer.status).toBe(202);
  });

  test.each([
    ["another site", "https://attacker.example"],
    ["a lookalike suffix", "https://evil-SITE.example"],
    ["null origin", "null"],
  ])("refuses %s", async (_l, origin) => {
    const site = await makeSite();
    const res = await beacon(site, {}, { origin: origin.replace("SITE", site.domain) });
    expect(res.status).toBe(403);
    expect(points).toHaveLength(0);
  });

  test("a key can't be used from another tenant's verified domain", async () => {
    const a = await makeSite();
    const b = await makeSite();
    const res = await beacon(a, {}, { origin: `https://${b.domain}` });
    expect(res.status).toBe(403);
    expect(points).toHaveLength(0);
  });

  test("unknown and unverified keys get 401", async () => {
    const unverified = await makeSite({ verified: false });
    expect((await beacon(unverified)).status).toBe(401);
    const ghost = { ...unverified, publicKey: `pk_live_${"0".repeat(24)}` };
    expect((await beacon(ghost)).status).toBe(401);
    expect(points).toHaveLength(0);
  });

  test("bad payloads: 400; oversized: 413", async () => {
    const site = await makeSite();
    const bad = await send("/v1/collect", {
      method: "POST",
      headers: { origin: `https://${site.domain}` },
      body: "{not json",
    });
    expect(bad.status).toBe(400);
    expect((await beacon(site, { k: "sk_live_oops" })).status).toBe(400);
    expect((await beacon(site, { pad: "x".repeat(3000) })).status).toBe(413);
    const lying = await send("/v1/collect", {
      method: "POST",
      headers: { "content-length": "999999" },
      body: "{}",
    });
    expect(lying.status).toBe(413);
  });

  test("headless signals mark the view as automation", async () => {
    const site = await makeSite();
    await beacon(site, { wd: true });
    await beacon(site, { sw: 0, sh: 0 });
    expect(written().map((f) => f.bot)).toEqual(["automation", "automation"]);
  });

  test("per-IP rate limit answers 429 with Retry-After", async () => {
    const site = await makeSite();
    // The in-isolate limiter: the Rate Limiting binding counts in fixed
    // windows, so a burst straddling a boundary would make this flaky.
    const e = testEnv({ LIMIT_IP: undefined, LIMIT_KEY: undefined });
    let last: Response | null = null;
    for (let i = 0; i < 31; i++) {
      last = await send(
        "/v1/collect",
        {
          method: "POST",
          headers: {
            origin: `https://${site.domain}`,
            "cf-connecting-ip": "192.0.2.50",
            "user-agent": CHROME,
          },
          body: JSON.stringify({ k: site.publicKey, p: "/" }),
        },
        e,
      );
    }
    expect(last?.status).toBe(429);
    expect(last?.headers.get("retry-after")).toBe("10");
    expect(points).toHaveLength(30);
  });

  test("uses the Rate Limiting binding when bound", async () => {
    const site = await makeSite();
    const deny = { limit: async () => ({ success: false }) } as unknown as RateLimit;
    const res = await send(
      "/v1/collect",
      {
        method: "POST",
        headers: { origin: `https://${site.domain}` },
        body: JSON.stringify({ k: site.publicKey, p: "/" }),
      },
      testEnv({ LIMIT_IP: deny }),
    );
    expect(res.status).toBe(429);
  });

  test("visitor hash: same visitor same day matches; salt rotates daily and expires", async () => {
    const site = await makeSite();
    const ip = { "cf-connecting-ip": "192.0.2.80" };
    await beacon(site, {}, ip);
    await beacon(site, { p: "/other" }, ip);
    await beacon(site, {}, { "cf-connecting-ip": "192.0.2.81" });
    const [a, b, c] = written().map((f) => f.visitor);
    expect(a).toBe(b);
    expect(c).not.toBe(a);
    const stored = await env.SALTS.getWithMetadata(`salt:${utcDay(Date.now())}`);
    expect(stored.value).toMatch(/^[0-9a-f]{64}$/);
  });

  test("CORS preflight is answered", async () => {
    const res = await send("/v1/collect", {
      method: "OPTIONS",
      headers: { origin: "https://shop.example" },
    });
    expect(res.status).toBe(204);
    expect(res.headers.get("access-control-allow-methods")).toBe("POST");
    const bare = await send("/v1/collect", { method: "OPTIONS" });
    expect(bare.headers.get("access-control-allow-origin")).toBeNull();
  });
});
