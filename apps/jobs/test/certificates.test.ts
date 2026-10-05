import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { createDb, schema } from "@soc/db";
import {
  checkCertificate,
  CERTSPOTTER_URL,
  CT_LOG_URL,
  latestExpiry,
  lookupExpiry,
} from "../src/jobs/certificates.ts";
import { emailChannel, installWorld, makeSite, rows, useSites, world } from "./world.ts";

beforeEach(() => installWorld());
afterEach(() => vi.restoreAllMocks());

const DAY = 86_400_000;
const NOW = Date.UTC(2026, 9, 5, 0, 0);

const cert = (names: string, notAfter: string, notBefore = "2026-01-01T00:00:00") => ({
  name_value: names,
  not_after: notAfter,
  not_before: notBefore,
});

describe("latestExpiry", () => {
  test("the newest valid certificate that covers the exact host", () => {
    const list = [
      cert("shop.example.com\nwww.shop.example.com", "2026-11-01T00:00:00"),
      cert("*.example.com", "2026-12-01T00:00:00"),
      cert("other.example.com", "2027-06-01T00:00:00"),
      cert("shop.example.com", "2027-01-01T00:00:00", "2027-01-01T00:00:00"),
      cert("shop.example.com", "not a date"),
      cert("*.shop.example.com", "2027-05-01T00:00:00"),
    ];
    expect(latestExpiry(list, "shop.example.com", NOW)).toBe(Date.UTC(2026, 11, 1));
    expect(
      latestExpiry([cert("SHOP.EXAMPLE.COM", "2026-11-02T00:00:00Z")], "shop.example.com", NOW),
    ).toBe(Date.UTC(2026, 10, 2));
    expect(latestExpiry([{}], "shop.example.com", NOW)).toBeNull();
    expect(latestExpiry("nope", "shop.example.com", NOW)).toBeNull();
  });

  test("a failing or odd log answer is no answer", async () => {
    world.http[CT_LOG_URL] = () => new Response("busy", { status: 502 });
    expect(await lookupExpiry("shop.example.com", NOW)).toBeNull();
    // crt.sh down, Cert Spotter up.
    world.http[CERTSPOTTER_URL] = () =>
      Response.json([
        {
          dns_names: ["shop.example.com"],
          not_before: "2026-09-01T00:00:00Z",
          not_after: "2026-12-01T00:00:00Z",
        },
      ]);
    expect(await lookupExpiry("shop.example.com", NOW)).toBe(Date.UTC(2026, 11, 1));
    world.http[CERTSPOTTER_URL] = () => new Response("busy", { status: 503 });
    world.http[CT_LOG_URL] = () => new Response("<html>", { status: 200 });
    expect(await lookupExpiry("shop.example.com", NOW)).toBeNull();
  });
});

describe("checkCertificate", () => {
  test("stores the expiry and warns each channel once inside 14 days", async () => {
    const s = await makeSite();
    await useSites(s);
    await emailChannel(s.orgId, "ops@shop.example");
    let expiry = "2026-10-15T00:00:00";
    world.http[CT_LOG_URL] = (req) => {
      expect(new URL(req.url).searchParams.get("q")).toBe(s.domain);
      return Response.json([cert(s.domain, expiry)]);
    };
    // No uptime state yet: nothing to attach the expiry to.
    expect((await checkCertificate(env, NOW))?.siteId).toBe(s.siteId);
    expect(world.calls.some((c) => c.startsWith(CT_LOG_URL))).toBe(false);

    const scope = await createDb(env).forOrg(s.orgId).forSite(s.siteId);
    await scope.insert(schema.uptimeState, { status: "up", since: NOW });
    await checkCertificate(env, NOW);
    const stored = () =>
      rows<{ tls_expires_at: number }>(
        "SELECT tls_expires_at FROM uptime_state WHERE site_id = ?",
        s.siteId,
      );
    expect(await stored()).toEqual([{ tls_expires_at: Date.UTC(2026, 9, 15) }]);
    expect(world.mail.map((m) => m.subject)).toEqual([
      `[Certificate] ${s.domain}'s HTTPS certificate expires in 10 days`,
    ]);
    // Same certificate tomorrow: no second warning.
    await checkCertificate(env, NOW + DAY);
    expect(world.mail).toHaveLength(1);
    // Renewed far ahead: stored, no warning.
    expiry = "2027-01-15T00:00:00";
    await checkCertificate(env, NOW + 2 * DAY);
    expect(await stored()).toEqual([{ tls_expires_at: Date.UTC(2027, 0, 15) }]);
    expect(world.mail).toHaveLength(1);
  });

  test("an expired certificate says so; a failed lookup changes nothing", async () => {
    const s = await makeSite();
    await useSites(s);
    await emailChannel(s.orgId);
    const scope = await createDb(env).forOrg(s.orgId).forSite(s.siteId);
    await scope.insert(schema.uptimeState, { status: "up", since: NOW, tlsExpiresAt: 1 });
    world.http[CT_LOG_URL] = () => Response.json([cert(s.domain, "2026-10-01T00:00:00")]);
    await checkCertificate(env, NOW);
    expect(world.mail[0]?.subject).toBe(
      `[Certificate] ${s.domain}'s HTTPS certificate has expired`,
    );
    world.http[CT_LOG_URL] = () => new Response("down", { status: 500 });
    expect((await checkCertificate(env, NOW + DAY))?.siteId).toBe(s.siteId);
  });

  test("past the end of the list, the minute does nothing", async () => {
    const s = await makeSite();
    await useSites(s);
    expect(await checkCertificate(env, NOW + 5 * 60_000)).toBeNull();
  });
});
