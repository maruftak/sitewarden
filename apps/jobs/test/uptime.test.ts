import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import {
  bucket,
  checkUptime,
  MIN_BUCKETS,
  probe,
  siteList,
  SITES_KEY,
  UPTIME_PER_RUN,
} from "../src/jobs/uptime.ts";
import {
  emailChannel,
  installWorld,
  makeSite,
  publicHost,
  rows,
  useSites,
  world,
} from "./world.ts";

beforeEach(() => installWorld());
afterEach(() => vi.restoreAllMocks());

const MIN = 60_000;
/** One site sits in bucket 0, checked when the minute is a multiple of 5. */
const STEP = 5 * MIN;
const at = (d: number) => Math.floor(d / STEP) * STEP;

describe("probe", () => {
  test("up, degraded, server errors and failures", async () => {
    publicHost("ok.example.com");
    world.http["https://ok.example.com/"] = () => new Response("hello");
    expect(await probe("ok.example.com")).toMatchObject({ status: "up", code: 200, reason: null });
    expect(await probe("ok.example.com", undefined, -1)).toMatchObject({
      status: "degraded",
      reason: expect.stringMatching(/^Slow: \d+ ms to answer$/),
    });

    publicHost("broken.example.com");
    world.http["https://broken.example.com/"] = () => new Response("oops", { status: 503 });
    expect(await probe("broken.example.com")).toMatchObject({
      status: "down",
      code: 503,
      reason: "The server answered 503",
    });

    expect(await probe("nowhere.example.com")).toMatchObject({
      status: "down",
      reason: "This domain has no address yet. Check the spelling, or its DNS settings",
    });
    world.dns["inside.example.com"] = { A: ["10.0.0.5"] };
    expect((await probe("inside.example.com")).reason).toBe(
      "This domain points to a private address, which we never visit",
    );

    publicHost("slow.example.com");
    world.http["https://slow.example.com/"] = () => {
      throw new DOMException("timed out", "TimeoutError");
    };
    expect((await probe("slow.example.com")).reason).toBe("No answer within 10 seconds");
    publicHost("reset.example.com");
    world.http["https://reset.example.com/"] = () => {
      throw new TypeError("connection reset");
    };
    expect((await probe("reset.example.com")).reason).toBe("The connection failed");
  });

  test("a resolver failure reads as a lookup problem", async () => {
    vi.mocked(fetch).mockImplementationOnce(async () => new Response("bad", { status: 500 }));
    expect((await probe("any.example.com")).reason).toBe("We couldn't look up the domain");
  });
});

describe("site list and buckets", () => {
  test("each site is checked at least every 5 minutes, at most 10 a run", () => {
    const list = Array.from({ length: 23 }, (_, i) => i);
    const seen = new Set<number>();
    for (let m = 0; m < MIN_BUCKETS; m++) {
      const b = bucket(list, m);
      expect(b.length).toBeLessThanOrEqual(UPTIME_PER_RUN);
      b.forEach((i) => seen.add(i));
    }
    expect(seen.size).toBe(23);
    // More sites than fit: the interval stretches instead of dropping sites.
    const many = Array.from({ length: 95 }, (_, i) => i);
    const runs = Math.ceil(95 / UPTIME_PER_RUN);
    const covered = new Set(Array.from({ length: runs }, (_, m) => bucket(many, m)).flat());
    expect(covered.size).toBe(95);
  });

  test("the list comes from KV, or from D1 and is cached", async () => {
    await env.INTEL.delete(SITES_KEY);
    const s = await makeSite();
    const fromDb = await siteList(env);
    expect(fromDb.some((r) => r.siteId === s.siteId)).toBe(true);
    expect(await env.INTEL.get(SITES_KEY)).not.toBeNull();
  });
});

describe("checkUptime", () => {
  test("records changes only, re-checks before calling a site down, and tells channels", async () => {
    const s = await makeSite();
    await useSites(s);
    await emailChannel(s.orgId, "ops@shop.example");
    publicHost(s.domain);
    let status = 200;
    world.http[`https://${s.domain}/`] = () => new Response("ok", { status });
    // Pick a minute whose bucket holds the only site.
    const t0 = at(Date.UTC(2026, 9, 5, 9, 0));

    expect(await checkUptime(env, t0)).toEqual({ checked: 1, changed: 1 });
    const changes = () =>
      rows<{ status: string }>(
        "SELECT status FROM uptime_changes WHERE site_id = ? ORDER BY ts",
        s.siteId,
      );
    expect(await changes()).toEqual([{ status: "up" }]);
    expect(world.mail).toEqual([]);

    // Unchanged: nothing written.
    expect(await checkUptime(env, t0 + STEP)).toEqual({ checked: 1, changed: 0 });

    // A single blip that recovers on the re-check isn't an outage.
    let blips = 1;
    world.http[`https://${s.domain}/`] = () =>
      blips-- > 0 ? new Response("x", { status: 502 }) : new Response("ok");
    expect(await checkUptime(env, t0 + 2 * STEP)).toEqual({ checked: 1, changed: 0 });

    status = 500;
    world.http[`https://${s.domain}/`] = () => new Response("x", { status });
    expect(await checkUptime(env, t0 + 3 * STEP)).toEqual({ checked: 1, changed: 1 });
    expect(await changes()).toEqual([{ status: "up" }, { status: "down" }]);
    expect(world.mail).toEqual([
      expect.objectContaining({
        to: "ops@shop.example",
        subject: `[Down] ${s.domain} isn't responding`,
      }),
    ]);
    expect(world.mail[0]?.text).toContain("The server answered 500");
    expect(world.mail[0]?.text).toContain(`https://app.test/o/${s.orgId}/sites/${s.siteId}/uptime`);

    world.http[`https://${s.domain}/`] = () => new Response("ok");
    await checkUptime(env, t0 + 9 * STEP);
    expect(world.mail[1]?.subject).toBe(`[Back up] ${s.domain} is back up`);
    expect(world.mail[1]?.text).toContain("It was down for about 30 minutes.");
    const [state] = await rows<{ status: string; since: number }>(
      "SELECT status, since FROM uptime_state WHERE site_id = ?",
      s.siteId,
    );
    expect(state).toEqual({ status: "up", since: t0 + 9 * STEP });
  });

  test("an outage found on the first check still gets its recovery message, in hours", async () => {
    const s = await makeSite();
    await useSites(s);
    await emailChannel(s.orgId);
    publicHost(s.domain);
    world.http[`https://${s.domain}/`] = () => new Response("x", { status: 500 });
    const t0 = at(Date.UTC(2026, 9, 5, 10, 0));
    await checkUptime(env, t0);
    world.http[`https://${s.domain}/`] = () => new Response("ok");
    await checkUptime(env, t0 + 3 * 3_600_000);
    expect(world.mail.at(-1)?.text).toContain("about 3 hours");
  });

  test("an empty list is a quiet run", async () => {
    await env.INTEL.put(SITES_KEY, "[]");
    expect(await checkUptime(env, Date.UTC(2026, 9, 5, 11, 0))).toEqual({ checked: 0, changed: 0 });
  });
});

describe("analytics points", () => {
  test("one response-time point a quarter hour per site, and one on every change", async () => {
    const s = await makeSite();
    await useSites(s);
    publicHost(s.domain);
    world.http[`https://${s.domain}/`] = () => new Response("ok");
    const writes: unknown[] = [];
    const ae = { writeDataPoint: (p: unknown) => writes.push(p) } as AnalyticsEngineDataset;
    const withAe = { ...env, UPTIME: ae } as typeof env;
    const quarter = Math.floor(Date.UTC(2026, 9, 5, 9) / (15 * MIN)) * 15 * MIN;
    for (let i = 0; i < 6; i++) await checkUptime(withAe, quarter + i * 5 * MIN);
    // Six checks over 30 minutes: the first is a change, plus one per quarter hour.
    expect(writes).toHaveLength(2);
    expect(writes[0]).toMatchObject({ indexes: [s.siteId], blobs: ["up"] });
  });
});

test("a site deleted since the list was made doesn't stop the others from being checked", async () => {
  const [gone, down] = [await makeSite(), await makeSite()];
  await emailChannel(down.orgId, "ops@shop.example");
  await env.DB.prepare(
    "INSERT INTO uptime_state (org_id, site_id, status, since) VALUES (?, ?, 'up', 1)",
  )
    .bind(down.orgId, down.siteId)
    .run();
  // With five buckets, positions 0 and 5 are checked in the same minute.
  await useSites(gone, ...(await Promise.all([1, 2, 3, 4].map(() => makeSite()))), down);
  await env.DB.prepare("DELETE FROM sites WHERE id = ?").bind(gone.siteId).run();
  const errors = vi.spyOn(console, "error").mockImplementation(() => undefined);
  expect(await checkUptime(env, at(Date.now()))).toEqual({ checked: 2, changed: 1 });
  expect(world.mail.map((m) => m.subject)).toEqual([`[Down] ${down.domain} isn't responding`]);
  expect(errors).not.toHaveBeenCalled();
});
