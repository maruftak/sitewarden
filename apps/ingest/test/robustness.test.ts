/**
 * Regressions found by reviewing the pipeline against how it is really used
 * (ADR 0014): shared sender addresses, folded traffic, single-page apps,
 * deleted sites, cold starts and attacks that don't pause for our alerts.
 */
import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { createDb } from "@soc/db";
import { channelAad, seal } from "@soc/notify";
import { newId, SCAN_PARAM, scanToken } from "@soc/shared";
import { KEY_LIMIT, resetMemoryLimits } from "../src/lib/limits.ts";
import type { SiteMonitor } from "../src/monitor/site-monitor.ts";
import { INLINE_CHARS } from "../src/routes/events.ts";
import {
  beacon,
  CHROME,
  failNextQuery,
  makeSite,
  points,
  signedEvents,
  testEnv,
  written,
  type TestSite,
} from "./harness.ts";

beforeEach(() => {
  points.length = 0;
  resetMemoryLimits();
});
afterEach(() => vi.restoreAllMocks());

const DAY = 86_400_000;
/** The address every Worker's cross-zone requests come from. */
const WORKERS_ADDRESS = "2a06:98c0:3600::103";
const monitor = (site: TestSite) => env.SITE_MONITOR.get(env.SITE_MONITOR.idFromName(site.siteId));
const inside = (
  site: TestSite,
  fn: (m: SiteMonitor, state: DurableObjectState) => Promise<void>,
): Promise<void> =>
  runInDurableObject(monitor(site), (i, state) => fn(i as unknown as SiteMonitor, state));
const flush = (site: TestSite) => runDurableObjectAlarm(monitor(site));

interface IncidentRow {
  title: string;
  severity: string;
  techniques: string;
  event_count: number;
  summary_simple: string;
}
async function incidents(site: TestSite) {
  const { results } = await env.DB.prepare(
    "SELECT title, severity, techniques, summary_simple, event_count FROM incidents WHERE site_id = ? ORDER BY first_seen",
  )
    .bind(site.siteId)
    .all<IncidentRow>();
  return results.map((r) => ({ ...r, techniques: JSON.parse(r.techniques) as string[] }));
}

const request = (over: Record<string, unknown> = {}) => ({
  type: "request",
  ts: Date.now(),
  ip: "81.2.69.10",
  method: "GET",
  path: "/",
  status: 200,
  ua: CHROME,
  ...over,
});
const SQLI = { path: "/item", query: "id=1' OR '1'='1" };
const batch = (n: number, over: (i: number) => Record<string, unknown> = () => ({})) => ({
  events: Array.from({ length: n }, (_, i) => request(over(i))),
});

describe("limits", () => {
  const limited = testEnv({ LIMIT_IP: undefined, LIMIT_KEY: undefined });

  test("forty customers' edge connectors share one address without sharing a limit", async () => {
    const sites = await Promise.all(Array.from({ length: 40 }, () => makeSite()));
    for (const site of sites) {
      const { res } = await signedEvents(site, batch(1), {
        source: "edge",
        from: WORKERS_ADDRESS,
        env: limited,
      });
      expect(res.status).toBe(202);
    }
  });

  test("junk sent with a site's public key can't stop its real events", async () => {
    const site = await makeSite();
    const statuses = new Set<number>();
    for (let i = 0; i < KEY_LIMIT.limit + 20; i++) {
      const { res } = await signedEvents(site, "{}", {
        signature: "0".repeat(64),
        from: `198.51.100.${i % 200}`,
        env: limited,
      });
      statuses.add(res.status);
    }
    expect([...statuses]).toEqual([401]);
    expect((await signedEvents(site, batch(1), { env: limited })).res.status).toBe(202);
  });

  test("one address guessing signatures is slowed down", async () => {
    const site = await makeSite();
    const statuses: number[] = [];
    for (let i = 0; i < 31; i++) {
      const { res } = await signedEvents(site, "{}", {
        signature: "0".repeat(64),
        from: "198.51.100.9",
        env: limited,
      });
      statuses.push(res.status);
    }
    expect(statuses.at(-1)).toBe(429);
    expect(statuses.filter((s) => s === 401)).toHaveLength(30);
  });
});

describe("no false alarms", () => {
  test("a visitor's folded page loads aren't a flood", async () => {
    const site = await makeSite();
    const start = Date.now() - 300_000;
    await signedEvents(
      site,
      batch(60, (i) => ({
        path: `/assets/${i}.js`,
        ts: start + i * 100,
        count: 6,
        spanMs: 250_000,
      })),
      { source: "edge" },
    );
    await flush(site);
    expect(await incidents(site)).toEqual([]);
  });

  test("a single-page app answering /.env with its home page is a probe, not a leak", async () => {
    const site = await makeSite();
    await signedEvents(site, {
      events: [request({ path: "/.env", contentType: "text/html; charset=utf-8" })],
    });
    await flush(site);
    expect(await incidents(site)).toMatchObject([{ severity: "medium", techniques: ["WEB-007"] }]);
  });

  test("a scan that found the site answers everything lowers what a 200 proves", async () => {
    const [plain, spa] = [await makeSite(), await makeSite()];
    await env.DB.prepare(`UPDATE sites SET settings = '{"answersEverything":true}' WHERE id = ?`)
      .bind(spa.siteId)
      .run();
    for (const [i, site] of [plain, spa].entries()) {
      const probe = { events: [request({ path: "/uploads/x.php", ip: `81.2.69.${30 + i}` })] };
      await signedEvents(site, probe, { source: "logs" });
      await flush(site);
    }
    expect((await incidents(plain))[0]).toMatchObject({ severity: "critical" });
    expect((await incidents(spa))[0]).toMatchObject({ severity: "medium" });
    expect((await incidents(spa))[0]?.summary_simple).not.toContain("It may have worked");
  });

  test("our own weekly scan isn't reported as an attacker; a copied mark is", async () => {
    const [site, other] = [await makeSite(), await makeSite()];
    const mark = await scanToken(env.ENCRYPTION_KEY, site.siteId, Date.now());
    const probe = { path: "/.env", status: 404, query: `${SCAN_PARAM}=${mark}`, ip: "81.2.69.40" };
    await signedEvents(site, { events: [request(probe)] });
    await signedEvents(other, { events: [request(probe)] });
    await signedEvents(site, {
      events: [request({ ...probe, query: `${SCAN_PARAM}=${"0".repeat(24)}`, ip: "81.2.69.41" })],
    });
    await flush(site);
    await flush(other);
    expect((await incidents(site)).map((i) => i.title)).toEqual([
      expect.stringContaining("81.2.69.41"),
    ]);
    expect(await incidents(other)).toHaveLength(1);
  });

  test("one source coming back to the same site isn't called a wide campaign", async () => {
    const site = await makeSite();
    const db = createDb(env);
    const ip = "81.2.69.77";
    await inside(site, async (m, state) => {
      const e = {
        ...request({ ip, ...SQLI }),
        source: "sdk",
        bot: "human",
        hosting: false,
      } as const;
      for (let day = 0; day < 4; day++) {
        await m.ingest({
          orgId: site.orgId,
          siteId: site.siteId,
          items: [{ e: { ...e, tor: false, count: 1, ts: Date.now() + day * 3_600_000 } as never }],
        });
        await m.flush(Date.now() + day * 3_600_000);
      }
      expect([...(await state.storage.list({ prefix: "sighted:" })).keys()]).toHaveLength(1);
    });
    expect((await incidents(site)).length).toBeGreaterThan(1);
    expect((await db.ipReputation.get(ip))?.seenOnSitesCount).toBe(1);
    for (const i of await incidents(site)) expect(i.summary_simple).not.toContain("other websites");
    // Another site reporting it does count.
    const other = await makeSite();
    await signedEvents(other, { events: [request({ ip, ...SQLI })] });
    await flush(other);
    expect((await db.ipReputation.get(ip))?.seenOnSitesCount).toBe(2);
  });
});

describe("nothing missed", () => {
  test("an injection through a search box called keyword", async () => {
    const site = await makeSite();
    await signedEvents(site, {
      events: [request({ path: "/search", query: "keyword=' UNION SELECT null,null--" })],
    });
    expect(written()[0]?.rules).toBe("WEB-001");
  });

  test("password guessing on wp-login.php, and the guess that worked, from traffic alone", async () => {
    const site = await makeSite();
    const login = { method: "POST", path: "/wp-login.php", ip: "81.2.69.13" };
    await signedEvents(
      site,
      batch(25, () => login),
      { source: "edge" },
    );
    await flush(site);
    const [guessing] = await incidents(site);
    expect(guessing).toMatchObject({
      severity: "high",
      techniques: ["AUTH-010"],
      event_count: 25,
    });

    await signedEvents(site, { events: [request({ ...login, status: 302 })] }, { source: "edge" });
    await flush(site);
    const [worked] = await incidents(site);
    expect(worked?.severity).toBe("critical");
    expect(worked?.techniques).toContain("AUTH-004");
    expect(worked?.summary_simple).toContain("It may have worked");
    // The login that worked is one request seen two ways, so one more attempt.
    expect(worked?.event_count).toBe(26);

    const { results } = await env.DB.prepare(
      "SELECT type, count(*) AS n FROM security_events WHERE site_id = ? AND type LIKE 'auth.%' GROUP BY type ORDER BY type",
    )
      .bind(site.siteId)
      .all();
    expect(results).toEqual([
      { type: "auth.login.failure", n: 25 },
      { type: "auth.login.success", n: 1 },
    ]);
  });

  test("a guessed password on a site's own login, with only the middleware added", async () => {
    const site = await makeSite();
    const login = (status: number, over = {}) =>
      request({ method: "POST", path: "/api/auth/login", ip: "81.2.69.16", status, ...over });
    await signedEvents(
      site,
      { events: [401, 401, 401, 401, 401, 200].map((s) => login(s)) },
      { source: "sdk" },
    );
    await flush(site);
    const [worked] = await incidents(site);
    expect(worked).toMatchObject({ severity: "critical", techniques: ["AUTH-004"] });
    expect(worked?.event_count).toBe(6);

    // A site that locks accounts or limits attempts and answers 200 either way tells us nothing.
    const other = await makeSite();
    await signedEvents(
      other,
      { events: [429, 429, 423, 429, 429, 403, 200].map((s) => login(s, { path: "/login" })) },
      { source: "logs" },
    );
    await flush(other);
    expect(await incidents(other)).toEqual([]);
  });

  test("a site whose plugin reports logins doesn't get them twice", async () => {
    const site = await makeSite();
    const hash = "c".repeat(64);
    await signedEvents(
      site,
      {
        events: [
          { type: "auth.login.failure", ts: Date.now(), ip: "81.2.69.14", identifierHash: hash },
        ],
      },
      { source: "wordpress" },
    );
    await signedEvents(
      site,
      batch(3, () => ({ method: "POST", path: "/wp-login.php", ip: "81.2.69.14" })),
      { source: "edge" },
    );
    await flush(site);
    const row = await env.DB.prepare(
      "SELECT count(*) AS n FROM security_events WHERE site_id = ? AND type = 'auth.login.failure'",
    )
      .bind(site.siteId)
      .first<{ n: number }>();
    expect(row?.n).toBe(1);
  });

  test("a content site's ordinary day raises nothing (pages, assets, a verified crawler, 404s, RSS, a login)", async () => {
    const site = await makeSite();
    const now = Date.now();
    const GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    const BOT_IP = "66.249.66.1";
    // Verify the crawler the way ingest does: PTR under googlebot.com, forward back to the IP.
    const real = globalThis.fetch;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = new URL(new Request(input, init).url);
      if (url.hostname !== "cloudflare-dns.com") return real(input, init);
      const name = url.searchParams.get("name") ?? "";
      const type = url.searchParams.get("type") ?? "A";
      const answer =
        type === "PTR" && name.includes("66.249.66")
          ? ["crawl-66-249-66-1.googlebot.com"]
          : type === "A" && name.includes("googlebot.com")
            ? [BOT_IP]
            : null;
      if (!answer) return Response.json({ Status: 3 });
      const codes: Record<string, number> = { A: 1, PTR: 12 };
      return Response.json({
        Status: 0,
        Answer: answer.map((d) => ({ name, type: codes[type], data: d })),
      });
    });

    const pages = ["/", "/blog/hello-world", "/blog/second-post", "/about", "/contact"];
    const assets = ["/style.css", "/app.js", "/img/hero.webp", "/img/logo.svg", "/favicon.ico"];
    const events: object[] = [];
    // A handful of readers, each loading a page and its assets.
    for (let r = 0; r < 8; r++) {
      const ip = `203.0.113.${r + 10}`;
      const page = pages[r % pages.length];
      events.push({
        type: "request",
        ts: now + r * 1000,
        ip,
        method: "GET",
        path: page,
        status: 200,
        ua: CHROME,
      });
      for (const a of assets) {
        events.push({
          type: "request",
          ts: now + r * 1000,
          ip,
          method: "GET",
          path: a,
          status: 200,
          ua: CHROME,
        });
      }
    }
    // A verified Googlebot crawling a few pages and the sitemap and feed.
    for (const path of [...pages, "/sitemap.xml", "/feed", "/robots.txt"]) {
      events.push({
        type: "request",
        ts: now,
        ip: BOT_IP,
        method: "GET",
        path,
        status: 200,
        ua: GOOGLEBOT,
      });
    }
    // Ordinary broken links and a missing favicon: a few 404s, well under the scanner threshold.
    for (const path of ["/old-link", "/img/missing.png", "/blog/deleted"]) {
      events.push({
        type: "request",
        ts: now,
        ip: "203.0.113.50",
        method: "GET",
        path,
        status: 404,
        ua: CHROME,
      });
    }
    // The author signs in, from their usual country, with no failures first.
    events.push({
      type: "auth.login.success",
      ts: now,
      ip: "81.2.69.144",
      country: "GB",
      identifierHash: "a".repeat(64),
    });

    await signedEvents(site, { events }, { source: "edge" });
    await flush(site);
    expect(await incidents(site)).toEqual([]);
  });

  test("a login with no country is geo-located so the new-country rule fires", async () => {
    const site = await makeSite();
    const acct = "e".repeat(64);
    // Team Cymru answers; no connector sends a country. 81.2.69.144 -> GB, then
    // 133.11.90.1 -> JP, a country the account hasn't used.
    const cymru: Record<string, string> = {
      "144.69.2.81.origin.asn.cymru.com": "2856 | 81.2.69.0/24 | GB | ripe | 2001-01-01",
      "1.90.11.133.origin.asn.cymru.com": "4713 | 133.11.0.0/16 | JP | apnic | 1997-03-01",
    };
    const real = globalThis.fetch;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = new URL(new Request(input, init).url);
      if (url.hostname !== "cloudflare-dns.com") return real(input, init);
      const txt = cymru[url.searchParams.get("name") ?? ""];
      if (!txt) return Response.json({ Status: 3 });
      return Response.json({ Status: 0, Answer: [{ name: "", type: 16, data: `"${txt}"` }] });
    });

    const login = (ip: string) => ({
      events: [{ type: "auth.login.success", ts: Date.now(), ip, identifierHash: acct }],
    });
    await signedEvents(site, login("81.2.69.144"), { source: "wordpress" });
    await flush(site);
    await signedEvents(site, login("133.11.90.1"), { source: "wordpress" });
    await flush(site);

    const found = (await incidents(site)).flatMap((i) => i.techniques);
    expect(found).toContain("AUTH-005");
  });

  test("a login from Tor is judged after the exit list is known", async () => {
    const site = await makeSite();
    await env.INTEL.put("tor:exits", JSON.stringify(["185.220.101.1"]));
    await signedEvents(site, {
      events: [{ type: "auth.login.success", ts: Date.now(), ip: "185.220.101.1" }],
    });
    await flush(site);
    expect((await incidents(site))[0]?.techniques).toContain("AUTH-007");
    await env.INTEL.delete("tor:exits");
  });

  test("a batch stuffed with long junk doesn't hide the attack behind it", async () => {
    const site = await makeSite();
    const junk = "/images/".repeat(250);
    const { res } = await signedEvents(site, {
      events: [
        ...batch(Math.ceil(INLINE_CHARS / junk.length) + 1, (i) => ({
          path: junk,
          ts: Date.now() + i,
        })).events,
        request({ ...SQLI, ip: "81.2.69.15" }),
      ],
    });
    expect(res.status).toBe(202);
    await flush(site);
    expect((await incidents(site)).flatMap((i) => i.techniques)).toContain("WEB-001");
  });

  test("two batches arriving at once on a cold start are both judged", async () => {
    const site = await makeSite();
    await Promise.all(
      [1, 2, 3, 4].map((n) =>
        signedEvents(site, { events: [request({ ...SQLI, ip: `81.2.69.${20 + n}` })] }),
      ),
    );
    await flush(site);
    expect(await incidents(site)).toHaveLength(4);
  });

  test("a database blip while starting up loses nothing after it", async () => {
    const site = await makeSite();
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    await inside(site, async (m) => {
      failNextQuery(m, /from "lists"/i);
      const items = [
        {
          e: {
            ...request(SQLI),
            source: "sdk",
            bot: "human",
            hosting: false,
            tor: false,
            count: 1,
          },
        },
      ] as never;
      await expect(m.ingest({ orgId: site.orgId, siteId: site.siteId, items })).rejects.toThrow();
      await m.ingest({ orgId: site.orgId, siteId: site.siteId, items });
      await m.flush();
    });
    expect(await incidents(site)).toHaveLength(1);
  });
});

describe("one message per incident", () => {
  test("even when the attack goes on while the alert is being delivered", async () => {
    const site = await makeSite();
    const id = newId();
    await env.DB.prepare(
      "INSERT INTO notification_channels (id, org_id, type, name, config_encrypted, min_severity, verified_at) VALUES (?, ?, 'email', 'Ops', ?, 'high', ?)",
    )
      .bind(
        id,
        site.orgId,
        await seal(
          "test-encryption-key-test-encryption-key",
          channelAad(site.orgId, id),
          JSON.stringify({ to: "ops@shop.example" }),
        ),
        Date.now(),
      )
      .run();
    let sent = 0;
    const real = globalThis.fetch;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      if (!new Request(input, init).url.startsWith("https://mail.test")) return real(input, init);
      sent += 1;
      await new Promise((r) => setTimeout(r, 150));
      return new Response("ok");
    });
    await Promise.all(
      Array.from({ length: 6 }, async (_, i) => {
        await new Promise((r) => setTimeout(r, i * 30));
        return signedEvents(site, { events: [request({ ...SQLI, path: `/item/${i}` })] });
      }),
    );
    await flush(site);
    expect(sent).toBe(1);
    const row = await env.DB.prepare("SELECT event_count FROM incidents WHERE site_id = ?")
      .bind(site.siteId)
      .first<{ event_count: number }>();
    expect(row?.event_count).toBe(6);
  });
});

describe("leaving nothing behind", () => {
  const stored = async (site: TestSite) => {
    let keys: string[] = [];
    let alarm: number | null = null;
    await inside(site, async (_m, state) => {
      keys = [...(await state.storage.list()).keys()];
      alarm = await state.storage.getAlarm();
    });
    return { keys, alarm };
  };
  const login = () => ({
    events: [
      {
        type: "auth.login.success",
        ts: Date.now(),
        ip: "81.2.69.15",
        country: "GB",
        identifierHash: "b".repeat(64),
      },
    ],
  });

  test("a deleted site's monitor forgets it and stops trying", async () => {
    const site = await makeSite();
    await signedEvents(site, login());
    expect((await stored(site)).keys).toContain(`login:${"b".repeat(64)}`);
    await env.DB.prepare("DELETE FROM sites WHERE id = ?").bind(site.siteId).run();
    await flush(site);
    expect(await stored(site)).toEqual({ keys: [], alarm: null });
  });

  test("a quiet monitor checks in weekly, and clears up old history", async () => {
    const site = await makeSite();
    await signedEvents(site, login());
    await flush(site);
    const { alarm } = await stored(site);
    expect((alarm ?? 0) - Date.now()).toBeGreaterThan(6 * DAY);
    await inside(site, async (_m, state) => {
      await state.storage.put({
        "login:old": { countries: { GB: 1 }, last: { country: "GB", ts: Date.now() - 90 * DAY } },
        "sighted:81.2.69.1": Date.now() - 30 * DAY,
        tidied: Date.now() - 8 * DAY,
      });
    });
    await flush(site);
    const { keys } = await stored(site);
    expect(keys).toContain(`login:${"b".repeat(64)}`);
    expect(keys).not.toContain("login:old");
    expect(keys).not.toContain("sighted:81.2.69.1");
  });

  test("a quiet site deleted meanwhile is cleared out at that check", async () => {
    const site = await makeSite();
    await signedEvents(site, login());
    await flush(site);
    await env.DB.prepare("DELETE FROM sites WHERE id = ?").bind(site.siteId).run();
    await inside(site, async (_m, state) => state.storage.put("tidied", Date.now() - 8 * DAY));
    await flush(site);
    expect(await stored(site)).toEqual({ keys: [], alarm: null });
  });
});

test("snippet beacons still count while a site's signed events flow", async () => {
  const site = await makeSite();
  expect((await beacon(site)).status).toBe(202);
});
