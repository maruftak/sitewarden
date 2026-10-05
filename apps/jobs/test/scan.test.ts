import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { createDb, schema } from "@soc/db";
import { EXPOSED_FILES } from "@soc/scanner";
import { runScan, SCAN_REQUESTED_KEY, scanRequested, scanWeekly } from "../src/jobs/scan.ts";
import { installWorld, makeSite, publicHost, rows, world } from "./world.ts";

beforeEach(() => installWorld());
afterEach(() => vi.restoreAllMocks());

const ids = (f: { id: string }[]) => f.map((x) => x.id);
const GOOD = new Headers({
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=()",
});

describe("running a scan", () => {
  test("fetches like a browser, records findings and the grade", async () => {
    const s = await makeSite();
    publicHost(s.domain);
    world.dns[s.domain] = { A: ["93.184.216.34"], TXT: ["v=spf1 -all"] };
    world.dns[`_dmarc.${s.domain}`] = { TXT: ["v=DMARC1; p=quarantine"] };
    world.dns[`google._domainkey.${s.domain}`] = { TXT: ["v=DKIM1; k=rsa; p=MIGf"] };
    world.http[`https://${s.domain}/`] = () =>
      new Response('<meta name="generator" content="WordPress 6.4.2">', {
        headers: { ...Object.fromEntries(GOOD), "set-cookie": "sid=1; Path=/" },
      });
    world.http[`http://${s.domain}/`] = () =>
      new Response(null, { status: 301, headers: { location: `https://${s.domain}/` } });
    world.http[`https://${s.domain}/.env`] = () => new Response("APP_KEY=base64:abc\n");
    for (const f of EXPOSED_FILES.slice(1)) {
      world.http[`https://${s.domain}${f.path}`] = () =>
        new Response("<html>Not found</html>", { status: 404 });
    }
    const out = await runScan(env, { ...s, domainAscii: s.domain, timezone: "UTC" }, Date.now());
    expect(ids(out.findings)).toEqual(["cookies", "versions", "exposed:/.env"]);
    expect(out.score).toBe(100 - 8 - 3 - 40);
    expect(out.grade).toBe("F");
    const [row] = await rows<{ score: number; findings: string }>(
      "SELECT score, findings FROM scan_results WHERE site_id = ?",
      s.siteId,
    );
    expect(row?.score).toBe(49);
    const stored = JSON.parse(row?.findings ?? "[]") as { id: string; detail: string }[];
    // Expert mode gets the raw headers, as text.
    expect(stored.at(-1)).toMatchObject({ id: "headers" });
    expect(stored.at(-1)?.detail).toContain("x-content-type-options: nosniff");
  });

  test("an unreachable site is a finding, and the rest still runs", async () => {
    const s = await makeSite();
    const out = await runScan(env, { ...s, domainAscii: s.domain, timezone: "UTC" }, Date.now());
    expect(ids(out.findings)).toEqual(["unreachable", "spf", "dmarc", "dkim"]);
  });

  test("asked-for scans run from the minute job; weekly ones from the hourly job", async () => {
    const s = await makeSite();
    expect(await scanRequested(env, Date.now())).toBeNull();
    await env.INTEL.put(SCAN_REQUESTED_KEY, "1");
    // Nobody's request is outstanding: the flag is cleared.
    const now = Date.now();
    for (const r of await createDb(env).jobs.verifiedSites(5000)) {
      await (
        await createDb(env).forOrg(r.orgId).forSite(r.siteId)
      ).insert(schema.scanResults, {
        id: crypto.randomUUID(),
        ts: now - 1000,
        kind: "full",
        score: 90,
      });
    }
    expect(await scanRequested(env, now)).toBeNull();
    expect(await env.INTEL.get(SCAN_REQUESTED_KEY)).toBeNull();
    expect(await scanWeekly(env, now)).toBeNull();

    await createDb(env).forOrg(s.orgId).update(schema.sites, { scanRequestedAt: now });
    await env.INTEL.put(SCAN_REQUESTED_KEY, "1");
    expect((await scanRequested(env, now + 1))?.siteId).toBe(s.siteId);
    expect((await scanWeekly(env, now + 8 * 86_400_000))?.siteId).toBeTruthy();
  });
});
