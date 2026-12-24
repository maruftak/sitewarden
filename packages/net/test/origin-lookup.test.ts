import { afterEach, expect, test, vi } from "vitest";
import { reverseDnsName } from "../src/ip.ts";
import { cymruName, lookupOrigin, parseOrigin } from "../src/origin-lookup.ts";
import { fakeNet } from "./fake-net.ts";

afterEach(() => vi.restoreAllMocks());

test("builds the Team Cymru query name for IPv4 and IPv6", () => {
  expect(cymruName("216.90.108.31")).toBe("31.108.90.216.origin.asn.cymru.com");
  // Same reversed labels as a PTR query, under the IPv6 origin zone.
  const v6 = "2001:4860:4860::8888";
  expect(cymruName(v6)).toBe(reverseDnsName(v6)?.replace(/\.ip6\.arpa$/, ".origin6.asn.cymru.com"));
  expect(cymruName(v6)).toMatch(/^8\.8\.8\.8\..*\.origin6\.asn\.cymru\.com$/);
  expect(cymruName("not-an-ip")).toBeNull();
});

test("parses the pipe-delimited answer, first AS wins", () => {
  expect(parseOrigin("23028 | 216.90.108.0/24 | US | arin | 1998-09-25")).toEqual({
    asn: 23028,
    country: "US",
  });
  // Several origins: the first is the one.
  expect(parseOrigin("1234 5678 | 1.0.0.0/8 | gb | ripe | 2010-01-01")).toEqual({
    asn: 1234,
    country: "GB",
  });
  // A country with no usable AS, and junk, each yield only what's valid.
  expect(parseOrigin("NA | | FR | | ")).toEqual({ country: "FR" });
  expect(parseOrigin("nonsense")).toEqual({});
});

test("looks up both AS and country in one query", async () => {
  fakeNet({
    dns: {
      "31.108.90.216.origin.asn.cymru.com": {
        TXT: ['"23028 | 216.90.108.0/24 | US | arin | 1998-09-25"'],
      },
    },
  });
  expect(await lookupOrigin("216.90.108.31")).toEqual({ asn: 23028, country: "US" });
});

test("an address with no mapping or no origin returns null", async () => {
  fakeNet({ dns: {} }); // NXDOMAIN
  expect(await lookupOrigin("203.0.113.9")).toBeNull();
  expect(await lookupOrigin("10.0.0.1")).toBeNull(); // no mapping for a private address
  expect(await lookupOrigin("garbage")).toBeNull();
});
