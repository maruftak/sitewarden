import { describe, expect, test } from "vitest";
import { cleanListValue, inCidr, matchesAny, matchesEntry } from "../src/lists.ts";

describe("CIDR", () => {
  test.each([
    ["203.0.113.7", "203.0.113.0/24", true],
    ["203.0.114.7", "203.0.113.0/24", false],
    ["10.1.2.3", "0.0.0.0/0", true],
    ["2001:db8::1", "2001:db8::/32", true],
    ["2001:db9::1", "2001:db8::/32", false],
    ["2001:db8::1", "2001:db8::1/128", true],
    ["203.0.113.7", "2001:db8::/32", false],
    ["203.0.113.7", "203.0.113.0/33", false],
    ["2001:db8::1", "2001:db8::/129", false],
    ["nonsense", "10.0.0.0/8", false],
    ["1:2:3", "1::/16", false],
    ["1::2::3", "1::/16", false],
  ])("%s in %s: %s", (ip, cidr, expected) => {
    expect(inCidr(ip, cidr)).toBe(expected);
  });
});

describe("entries", () => {
  const s = { ip: "203.0.113.7", asn: 14061, country: "NL", ua: "UptimeRobot/2.0" };
  test.each([
    [{ match: "ip", value: "203.0.113.7" }, true],
    [{ match: "ip", value: "203.0.113.8" }, false],
    [{ match: "cidr", value: "203.0.113.0/24" }, true],
    [{ match: "asn", value: "AS14061" }, true],
    [{ match: "country", value: "nl" }, true],
    [{ match: "user_agent", value: "uptimerobot" }, true],
    [{ match: "user_agent", value: "up" }, false],
    [{ match: "ip", value: "203.0.113.7", expiresAt: 1 }, false],
  ] as const)("%o -> %s", (entry, expected) => {
    expect(matchesEntry(s, entry, 1000)).toBe(expected);
  });

  test("missing fields never match", () => {
    for (const match of ["ip", "cidr", "asn", "country", "user_agent"] as const) {
      expect(matchesEntry({}, { match, value: "x" })).toBe(false);
    }
    expect(
      matchesAny(s, [
        { match: "asn", value: "1" },
        { match: "country", value: "NL" },
      ]),
    ).toBe(true);
    expect(matchesAny(s, [])).toBe(false);
  });
});

test.each([
  ["ip", " 203.0.113.7 ", "203.0.113.7"],
  ["ip", "2001:DB8::1", "2001:db8::1"],
  ["ip", "999.1.1.1", null],
  ["cidr", "203.0.113.0/24", "203.0.113.0/24"],
  ["cidr", "2001:db8::/32", "2001:db8::/32"],
  ["cidr", "203.0.113.0/40", null],
  ["cidr", "x/8", null],
  ["asn", "AS14061", "14061"],
  ["asn", "as99999999999", null],
  ["country", "gb", "GB"],
  ["country", "GBR", null],
  ["user_agent", "Uptime", "Uptime"],
  ["user_agent", "ab", null],
] as const)("clean %s %j -> %j", (match, raw, out) => {
  expect(cleanListValue(match, raw)).toBe(out);
});
