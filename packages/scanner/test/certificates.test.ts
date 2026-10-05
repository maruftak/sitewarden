import { afterEach, describe, expect, test, vi } from "vitest";
import { CT_LOG_URL, latestCertificate, latestExpiry, lookupCertificate } from "../src/index.ts";

const NOW = Date.parse("2026-10-05T12:00:00Z");
const entry = (
  name: string,
  notBefore: string,
  notAfter: string,
  issuer = "C=US, O=Let's Encrypt",
) => ({
  name_value: name,
  not_before: notBefore,
  not_after: notAfter,
  issuer_name: issuer,
});

describe("latestCertificate", () => {
  test("the newest valid certificate for the exact host or a one-level wildcard wins", () => {
    const entries = [
      entry("shop.example.com", "2026-07-01T00:00:00", "2026-09-29T00:00:00"),
      entry("*.example.com\nexample.com", "2026-08-01T00:00:00", "2026-10-30T00:00:00", "R11"),
      entry("SHOP.example.com", "2026-09-01T00:00:00", "2026-11-30T00:00:00Z", "R12"),
    ];
    expect(latestCertificate(entries, "shop.example.com", NOW)).toEqual({
      expiresAt: Date.parse("2026-11-30T00:00:00Z"),
      issuer: "R12",
      names: ["shop.example.com"],
    });
    expect(latestExpiry(entries, "example.com", NOW)).toBe(Date.parse("2026-10-30T00:00:00Z"));
  });

  test("ignores certificates for other names, deeper hosts, the future or bad dates", () => {
    const entries = [
      entry("*.example.com", "2026-01-01T00:00:00", "2027-01-01T00:00:00"),
      entry("other.example.org", "2026-01-01T00:00:00", "2027-01-01T00:00:00"),
      entry("a.b.example.com", "2026-11-01T00:00:00+00:00", "2027-02-01T00:00:00+00:00"),
      entry("a.b.example.com", "2026-01-01T00:00:00", "not a date"),
      { not_after: "2027-01-01T00:00:00" },
    ];
    expect(latestCertificate(entries, "a.b.example.com", NOW)).toBeNull();
    expect(latestCertificate({ error: "rate limited" }, "example.com", NOW)).toBeNull();
    expect(latestExpiry([], "example.com", NOW)).toBeNull();
  });

  test("caps what it keeps from the log", () => {
    const names = Array.from({ length: 30 }, (_, i) => `n${i}.example.com`).concat("example.com");
    const cert = latestCertificate(
      [entry(names.join("\n"), "2026-01-01T00:00:00", "2027-01-01T00:00:00", "x".repeat(500))],
      "example.com",
      NOW,
    );
    expect(cert?.names).toHaveLength(20);
    expect(cert?.issuer).toHaveLength(200);
  });
});

describe("lookupCertificate", () => {
  afterEach(() => vi.restoreAllMocks());

  test("asks crt.sh for unexpired certificates of the host", async () => {
    const fetch = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(
        Response.json([entry("example.com", "2026-01-01T00:00:00", "2027-01-01T00:00:00")]),
      );
    const cert = await lookupCertificate("example.com", NOW);
    expect(cert?.expiresAt).toBe(Date.parse("2027-01-01T00:00:00Z"));
    expect(String(fetch.mock.calls[0]?.[0])).toBe(
      `${CT_LOG_URL}?q=example.com&output=json&exclude=expired`,
    );
  });

  test("an error page or a failed request means unknown, not a crash", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("busy", { status: 502 }));
    expect(await lookupCertificate("example.com", NOW)).toBeNull();
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new TypeError("network"));
    expect(await lookupCertificate("example.com", NOW)).toBeNull();
  });
});
