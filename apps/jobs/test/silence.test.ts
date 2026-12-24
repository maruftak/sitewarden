import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { createDb } from "@soc/db";
import { checkSilence, dueSites } from "../src/jobs/silence.ts";
import { emailChannel, installWorld, makeSite, useSites, world, type TestSite } from "./world.ts";

beforeEach(() => installWorld());
afterEach(() => vi.restoreAllMocks());

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** Midnight UTC: the first site in the list is due. */
const now = Math.floor(Date.now() / DAY) * DAY;

/** Traffic every six hours for `days` days, ending `quietFor` ago. */
async function traffic(site: TestSite, days: number, quietFor: number) {
  const last = Math.floor((now - quietFor) / HOUR) * HOUR;
  await createDb(env).jobs.insertRollups(
    Array.from({ length: days * 4 }, (_, i) => ({
      orgId: site.orgId,
      siteId: site.siteId,
      hour: last - i * 6 * HOUR,
      pageviews: 3,
    })),
  );
}

describe("a connected site goes quiet", () => {
  test("its workspace is told once, and again only after it came back", async () => {
    const site = await makeSite();
    await emailChannel(site.orgId, "ops@shop.example");
    await traffic(site, 7, 30 * HOUR);
    await useSites(site);
    expect(await checkSilence(env, now)).toEqual([site.siteId]);
    expect(world.mail).toHaveLength(1);
    expect(world.mail[0]).toMatchObject({
      to: "ops@shop.example",
      subject: `[Monitoring] We've stopped hearing from ${site.domain}`,
    });
    expect(world.mail[0]?.text).toContain(`/sites/${site.siteId}/connect`);
    expect(await checkSilence(env, now + DAY)).toEqual([]);

    await createDb(env).jobs.insertRollups([
      { orgId: site.orgId, siteId: site.siteId, hour: now, pageviews: 1 },
    ]);
    expect(await checkSilence(env, now + 2 * DAY)).toEqual([site.siteId]);
  });

  test("owners hear by email when the workspace has no channel", async () => {
    const site = await makeSite();
    await traffic(site, 7, 30 * HOUR);
    await useSites(site);
    await checkSilence(env, now);
    expect(world.mail.map((m) => m.to)).toEqual([
      expect.stringMatching(/^owner\d+@shop\.example$/),
    ]);
  });

  test("a site that is often quiet, still talking, or down is left alone", async () => {
    const [rare, busy, down] = [await makeSite(), await makeSite(), await makeSite()];
    await traffic(rare, 3, 30 * HOUR);
    await traffic(busy, 7, 2 * HOUR);
    await traffic(down, 7, 30 * HOUR);
    await env.DB.prepare(
      "INSERT INTO uptime_state (org_id, site_id, status, since) VALUES (?, ?, 'down', ?)",
    )
      .bind(down.orgId, down.siteId, now - 30 * HOUR)
      .run();
    for (const site of [rare, busy, down]) {
      await useSites(site);
      expect(await checkSilence(env, now)).toEqual([]);
    }
    expect(world.mail).toEqual([]);
  });

  test("every site is looked at once a day", () => {
    const list = Array.from({ length: 100 }, (_, i) => ({ siteId: String(i) })) as never[];
    const seen = Array.from({ length: 24 }, (_, h) => dueSites(list, now + h * HOUR)).flat();
    expect(seen).toHaveLength(100);
    expect(new Set(seen).size).toBe(100);
  });
});
