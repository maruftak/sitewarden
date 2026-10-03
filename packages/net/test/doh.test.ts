import { afterEach, expect, test, vi } from "vitest";
import { DnsError, joinTxt, resolve } from "../src/doh.ts";
import { fakeNet } from "./fake-net.ts";

afterEach(() => vi.restoreAllMocks());

test("joins multi-chunk TXT records and unescapes quotes", () => {
  expect(joinTxt('"abc" "def"')).toBe("abcdef");
  expect(joinTxt('"a\\"b"')).toBe('a"b');
  expect(joinTxt("plain")).toBe("plain");
});

test("returns answers of the requested type only", async () => {
  fakeNet({ dns: { "example.com": { A: ["93.184.215.14"], TXT: ['"v=spf1 -all"'] } } });
  expect(await resolve("example.com", "A")).toEqual(["93.184.215.14"]);
  expect(await resolve("example.com", "TXT")).toEqual(["v=spf1 -all"]);
});

test("NXDOMAIN is an empty answer, not an error", async () => {
  fakeNet({});
  expect(await resolve("missing.example", "A")).toEqual([]);
});

test("resolver failure raises DnsError", async () => {
  vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("nope", { status: 502 }));
  await expect(resolve("example.com", "A")).rejects.toBeInstanceOf(DnsError);
});

test("custom endpoint is honoured", async () => {
  const spy = vi
    .spyOn(globalThis, "fetch")
    .mockResolvedValue(Response.json({ Status: 0, Answer: [] }));
  await resolve("example.com", "TXT", "http://127.0.0.1:9999/dns-query");
  expect(String(spy.mock.calls[0]?.[0])).toMatch(
    /^http:\/\/127\.0\.0\.1:9999\/dns-query\?name=example\.com&type=TXT$/,
  );
});

test.each([
  ["network error", () => Promise.reject(new TypeError("down"))],
  ["non-JSON body", () => Promise.resolve(new Response("<html>"))],
  ["SERVFAIL", () => Promise.resolve(Response.json({ Status: 2 }))],
])("%s raises DnsError", async (_label, impl) => {
  vi.spyOn(globalThis, "fetch").mockImplementation(impl);
  await expect(resolve("example.com", "A")).rejects.toBeInstanceOf(DnsError);
});

test("a NOERROR reply with no Answer is empty", async () => {
  vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({ Status: 0 }));
  expect(await resolve("example.com", "AAAA")).toEqual([]);
});

test("only resolver faults are transient; DNS answers are not", async () => {
  const outcome = async (impl: () => Promise<Response>) => {
    vi.spyOn(globalThis, "fetch").mockImplementation(impl);
    const err = await resolve("example.com", "TXT").catch((e: unknown) => e);
    vi.restoreAllMocks();
    return (err as DnsError).transient;
  };
  expect(await outcome(() => Promise.reject(new TypeError("down")))).toBe(true);
  expect(await outcome(() => Promise.resolve(new Response("", { status: 503 })))).toBe(true);
  expect(await outcome(() => Promise.resolve(new Response("<html>")))).toBe(true);
  expect(await outcome(() => Promise.resolve(Response.json({ Status: 2 })))).toBe(false);
});
