import { beforeEach, describe, expect, test } from "vitest";
import { resetMemoryLimits } from "../src/lib/limits.ts";
import { makeSite, points, send, signedEvents, testEnv, written } from "./harness.ts";

beforeEach(() => {
  points.length = 0;
  resetMemoryLimits();
});

const request = (over: Record<string, unknown> = {}) => ({
  type: "request",
  ts: Date.now(),
  ip: "203.0.113.9",
  method: "post",
  path: "/wp-login.php?redirect_to=x",
  status: 401,
  ua: "python-requests/2.32",
  durationMs: 12.5,
  bytes: 512,
  ...over,
});

describe("POST /v1/events", () => {
  test("a signed batch becomes one point per event for the key's site", async () => {
    const site = await makeSite();
    const { res } = await signedEvents(site, {
      events: [request(), request({ type: "auth.login.failure", country: "NL", asn: 14061 })],
    });
    expect(res.status).toBe(202);
    expect(await res.json()).toEqual({ accepted: 2 });
    expect(points.map((p) => p.indexes[0])).toEqual([site.siteId, site.siteId]);
    const [req, auth] = written();
    expect(req).toEqual({
      source: "sdk",
      kind: "request",
      path: "/wp-login.php",
      country: "",
      asn: "",
      bot: "automation",
      device: "unknown",
      statusClass: "4xx",
      visitor: "",
      referrer: "",
      method: "POST",
      botName: "python-requests",
      rules: "",
      count: 1,
      durationMs: 12.5,
      bytes: 512,
      status: 401,
    });
    expect(auth).toMatchObject({
      kind: "auth.login.failure",
      path: "/wp-login.php",
      country: "NL",
      asn: "14061",
    });
    expect(JSON.stringify(points)).not.toContain("203.0.113.9");
  });

  test("wrong secret, another site's secret, or tampered body: 401", async () => {
    const a = await makeSite();
    const b = await makeSite();
    const batch = { events: [request()] };
    expect((await signedEvents(a, batch, { secret: "sk_live_wrong" })).res.status).toBe(401);
    // b's valid signature presented with a's key (cross-tenant forgery).
    expect((await signedEvents(a, batch, { secret: b.secretKey })).res.status).toBe(401);
    const good = await signedEvents(a, batch);
    const tampered = await send("/v1/events", {
      method: "POST",
      headers: {
        "x-site-key": a.publicKey,
        "x-timestamp": good.timestamp,
        "x-signature": (await signedEvents(a, { events: [request({ ts: 1 })] })).signature,
      },
      body: good.body,
    });
    expect(tampered.status).toBe(401);
  });

  test("timestamps outside five minutes are refused", async () => {
    const site = await makeSite();
    const old = await signedEvents(
      site,
      { events: [request()] },
      { timestamp: Date.now() - 6 * 60_000 },
    );
    expect(old.res.status).toBe(401);
    expect(await old.res.json()).toEqual({ error: "stale" });
    const future = await signedEvents(
      site,
      { events: [request()] },
      { timestamp: Date.now() + 6 * 60_000 },
    );
    expect(future.res.status).toBe(401);
  });

  test("a replayed request is refused", async () => {
    const site = await makeSite();
    const first = await signedEvents(site, { events: [request()] });
    expect(first.res.status).toBe(202);
    const again = await send("/v1/events", {
      method: "POST",
      headers: {
        "x-site-key": site.publicKey,
        "x-timestamp": first.timestamp,
        "x-signature": first.signature,
      },
      body: first.body,
    });
    expect(again.status).toBe(401);
    expect(await again.json()).toEqual({ error: "replayed" });
    expect(points).toHaveLength(1);
  });

  test("missing or malformed key, signature and timestamp", async () => {
    const site = await makeSite();
    const batch = { events: [request()] };
    expect((await signedEvents(site, batch, { key: "pk_live_short" })).res.status).toBe(401);
    expect((await signedEvents(site, batch, { signature: "nothex" })).res.status).toBe(401);
    const noTs = await send("/v1/events", {
      method: "POST",
      headers: { "x-site-key": site.publicKey, "x-signature": "a".repeat(64) },
      body: "{}",
    });
    expect(await noTs.json()).toEqual({ error: "stale" });
  });

  test("unverified sites are refused even with a valid signature", async () => {
    const site = await makeSite({ verified: false });
    expect((await signedEvents(site, { events: [request()] })).res.status).toBe(401);
  });

  test("valid signature over an invalid batch: 400, nothing stored", async () => {
    const site = await makeSite();
    expect((await signedEvents(site, { events: [] })).res.status).toBe(400);
    expect((await signedEvents(site, "not json")).res.status).toBe(400);
    expect((await signedEvents(site, { events: [request({ type: "evil" })] })).res.status).toBe(
      400,
    );
    expect(points).toHaveLength(0);
  });

  test("batches over 256 KB: 413", async () => {
    const site = await makeSite();
    const big = { events: [request({ path: "/".repeat(300 * 1024) })] };
    expect((await signedEvents(site, big)).res.status).toBe(413);
  });

  test("a site over its own limit gets 429, and nothing is counted", async () => {
    const site = await makeSite();
    const deny = {
      limit: async ({ key }: { key: string }) => ({ success: !key.startsWith("events:") }),
    };
    const { res } = await signedEvents(
      site,
      { events: [request()] },
      {
        env: testEnv({ LIMIT_KEY: deny as unknown as RateLimit }),
      },
    );
    expect(res.status).toBe(429);
    expect(res.headers.get("retry-after")).toBe("60");
    expect(points).toHaveLength(0);
  });
});
