import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { createDb, schema } from "@soc/db";
import {
  certificate,
  cookieFlags,
  emailSecurity,
  EXPOSED_FILES,
  exposedFile,
  grade,
  httpsRedirect,
  score,
  securityHeaders,
  versionDisclosure,
} from "../src/jobs/scan-checks.ts";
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

describe("checks", () => {
  test("grades", () => {
    expect([95, 85, 75, 65, 10].map(grade)).toEqual(["A", "B", "C", "D", "F"]);
    expect(score([])).toBe(100);
    expect(
      score([
        { id: "a", severity: "critical", title: "", detail: "", fix: "" },
        { id: "b", severity: "critical", title: "", detail: "", fix: "" },
        { id: "c", severity: "critical", title: "", detail: "", fix: "" },
      ]),
    ).toBe(0);
  });

  test("https redirect", () => {
    expect(httpsRedirect(301, "https://shop.example/", "shop.example")).toEqual([]);
    expect(httpsRedirect(null, null, "shop.example")).toEqual([]);
    expect(httpsRedirect(200, null, "shop.example")[0]?.detail).toBe(
      "http:// answered 200 instead of redirecting",
    );
    expect(httpsRedirect(302, "/login", "shop.example")[0]?.detail).toContain(
      "http://shop.example/login",
    );
  });

  test("security headers", () => {
    expect(securityHeaders(GOOD)).toEqual([]);
    expect(ids(securityHeaders(new Headers()))).toEqual([
      "hsts",
      "csp",
      "nosniff",
      "framing",
      "referrer",
      "permissions",
    ]);
    const weak = securityHeaders(
      new Headers({ ...Object.fromEntries(GOOD), "strict-transport-security": "max-age=300" }),
    );
    expect(weak).toEqual([
      expect.objectContaining({ id: "hsts", title: "HSTS is set for too short a time" }),
    ]);
    expect(
      ids(
        securityHeaders(
          new Headers({
            ...Object.fromEntries(GOOD),
            "content-security-policy": "",
            "x-frame-options": "DENY",
          }),
        ),
      ),
    ).toEqual(["csp"]);
  });

  test("cookie flags", () => {
    expect(cookieFlags(["sid=1; Secure; HttpOnly; SameSite=Lax"])).toEqual([]);
    expect(cookieFlags(["sid=1; Path=/", "pref=2; Secure; SameSite=Lax"])[0]?.detail).toBe(
      "sid (no Secure, HttpOnly, SameSite); pref (no HttpOnly)",
    );
  });

  test("version disclosure", () => {
    expect(versionDisclosure(new Headers({ server: "cloudflare" }), "<html>")).toEqual([]);
    expect(
      versionDisclosure(
        new Headers({ server: "nginx/1.18.0", "x-powered-by": "PHP/7.4" }),
        '<meta name="generator" content="WordPress 6.4.2">',
      )[0]?.detail,
    ).toBe("Server: nginx/1.18.0; x-powered-by: PHP/7.4; generator: WordPress 6.4.2");
  });

  test("exposed files need their real content, not a friendly 404", () => {
    const env_ = EXPOSED_FILES[0];
    const git = EXPOSED_FILES[1];
    const ds = EXPOSED_FILES[5];
    if (!env_ || !git || !ds) throw new Error("files");
    expect(exposedFile(env_, 200, "<html>Not found</html>")).toBeNull();
    expect(exposedFile(env_, 404, "DB_PASSWORD=x")).toBeNull();
    expect(exposedFile(env_, 200, "APP_KEY=secret\nDB_HOST=x")?.severity).toBe("critical");
    expect(exposedFile(git, 200, "ref: refs/heads/main")?.severity).toBe("critical");
    expect(exposedFile(ds, 200, "\0\0\0\u0001Bud1")?.severity).toBe("high");
  });

  test("email security", () => {
    const ok = {
      spf: "v=spf1 include:_spf.google.com -all",
      dmarc: "v=DMARC1; p=reject",
      dkim: ["google"],
    };
    expect(emailSecurity(ok)).toEqual([]);
    expect(ids(emailSecurity({ spf: null, dmarc: null, dkim: [] }))).toEqual([
      "spf",
      "dmarc",
      "dkim",
    ]);
    expect(ids(emailSecurity({ ...ok, spf: "v=spf1 +all", dmarc: "v=DMARC1; p=none" }))).toEqual([
      "spf-weak",
      "dmarc-none",
    ]);
    expect(ids(emailSecurity({ ...ok, dmarc: "v=DMARC1" }))).toEqual(["dmarc"]);
  });

  test("certificate", () => {
    const now = Date.UTC(2026, 9, 5);
    expect(certificate(null, now)).toEqual([]);
    expect(certificate(now + 30 * 86_400_000, now)).toEqual([]);
    expect(certificate(now + 5 * 86_400_000, now)[0]?.severity).toBe("high");
    expect(certificate(now - 86_400_000, now)[0]?.title).toBe("The HTTPS certificate has expired");
  });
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
