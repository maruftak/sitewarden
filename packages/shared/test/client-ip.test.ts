import { describe, expect, test } from "vitest";
import { inRange, isVisitorAddress, parseIp, visitor } from "../src/client-ip.ts";
import vectors from "./vectors/client-ip.json" with { type: "json" };

describe("the visitor's address", () => {
  test.each(vectors.cases)("$why", ({ remote, headers, ip, cloudflare }) => {
    const sent = headers as Record<string, string | undefined>;
    expect(visitor({ remote, header: (n) => sent[n] })).toEqual({ ip, viaCloudflare: cloudflare });
  });
});

describe("addresses", () => {
  test.each([
    "1.2.3",
    "1.2.3.4.5",
    "256.1.1.1",
    "::1::",
    "1:2:3",
    "1:2:3:4:5:6:7:8:9",
    "g::1",
    "",
    "::ffff:999.1.1.1",
  ])("%j isn't one", (s) => expect(parseIp(s)).toBeNull());

  test("ranges", () => {
    const has = (ip: string, cidr: string) => inRange(parseIp(ip) as Uint8Array, cidr);
    expect(has("104.23.255.255", "104.16.0.0/13")).toBe(true);
    expect(has("104.24.0.0", "104.16.0.0/13")).toBe(false);
    expect(has("2a06:98c7:ffff::1", "2a06:98c0::/29")).toBe(true);
    expect(has("2a06:98c8::1", "2a06:98c0::/29")).toBe(false);
    expect(has("10.0.0.1", "::/0")).toBe(false);
    expect(has("10.0.0.1", "nonsense")).toBe(false);
  });
});

test.each([
  ["203.0.113.7", true],
  ["2001:db8::1", true],
  ["unknown", false],
  ["", false],
  ["127.0.0.1", false],
  ["172.17.0.1", false],
  ["::ffff:10.0.0.1", false],
  ["104.16.0.1", false],
  ["2a06:98c0:3600::103", false],
])("%s stands for one visitor: %s", (ip, one) => {
  expect(isVisitorAddress(ip)).toBe(one);
});
