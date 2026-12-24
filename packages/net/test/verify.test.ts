import { afterEach, describe, expect, test, vi } from "vitest";
import { VERIFY_NAME, VERIFY_PATH } from "@soc/shared";
import { expectedMeta, expectedTxt, verifyAnyWay, verifyDomain } from "../src/verify.ts";
import { fakeNet } from "./fake-net.ts";

afterEach(() => vi.restoreAllMocks());

const TOKEN = "3f2a9c";
const PUBLIC = { A: ["93.184.215.14"] };

describe("dns", () => {
  test("passes with the exact TXT record among others", async () => {
    fakeNet({ dns: { "example.com": { TXT: ['"v=spf1 -all"', `"${expectedTxt(TOKEN)}"`] } } });
    expect(await verifyDomain("example.com", TOKEN, "dns")).toEqual({ ok: true });
  });

  test("fails with a different token", async () => {
    fakeNet({ dns: { "example.com": { TXT: [`"${expectedTxt("other")}"`] } } });
    const r = await verifyDomain("example.com", TOKEN, "dns");
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/TXT record was not found/);
  });

  test("fails with a token that merely contains ours", async () => {
    fakeNet({ dns: { "example.com": { TXT: [`"${expectedTxt(TOKEN)}x"`] } } });
    expect((await verifyDomain("example.com", TOKEN, "dns")).ok).toBe(false);
  });
});

describe("meta", () => {
  const page = (head: string) => () =>
    new Response(`<!doctype html><html><head>${head}</head><body></body></html>`);

  test("passes with the meta tag", async () => {
    fakeNet({
      dns: { "example.com": PUBLIC },
      http: { "https://example.com/": page(expectedMeta(TOKEN)) },
    });
    expect(await verifyDomain("example.com", TOKEN, "meta")).toEqual({ ok: true });
  });

  test("passes with attributes in any order", async () => {
    const tag = `<meta content="${TOKEN}" name="${VERIFY_NAME}" />`;
    fakeNet({ dns: { "example.com": PUBLIC }, http: { "https://example.com/": page(tag) } });
    expect((await verifyDomain("example.com", TOKEN, "meta")).ok).toBe(true);
  });

  test("ignores the token appearing in page text or comments", async () => {
    const html = `<!-- ${expectedMeta(TOKEN)} --><p>${TOKEN}</p>`;
    fakeNet({ dns: { "example.com": PUBLIC }, http: { "https://example.com/": page(html) } });
    expect((await verifyDomain("example.com", TOKEN, "meta")).ok).toBe(false);
  });

  test("explains a non-200 homepage", async () => {
    fakeNet({
      dns: { "example.com": PUBLIC },
      http: { "https://example.com/": () => new Response("down", { status: 503 }) },
    });
    expect(await verifyDomain("example.com", TOKEN, "meta")).toEqual({
      ok: false,
      reason: "Your homepage returned status 503",
    });
  });

  test("never fetches a private target", async () => {
    fakeNet({ dns: { "example.com": { A: ["10.0.0.5"] } } });
    expect(await verifyDomain("example.com", TOKEN, "meta")).toEqual({
      ok: false,
      reason: "This domain points to a private address, which we never visit",
    });
  });
});

describe("file", () => {
  const url = `https://example.com${VERIFY_PATH}`;

  test.each([TOKEN, `${TOKEN}\n`, expectedTxt(TOKEN)])("passes with body %j", async (body) => {
    fakeNet({ dns: { "example.com": PUBLIC }, http: { [url]: () => new Response(body) } });
    expect((await verifyDomain("example.com", TOKEN, "file")).ok).toBe(true);
  });

  test("fails on a soft-404 page", async () => {
    fakeNet({
      dns: { "example.com": PUBLIC },
      http: { [url]: () => new Response("<html>Not found</html>") },
    });
    expect((await verifyDomain("example.com", TOKEN, "file")).ok).toBe(false);
  });
});

describe("failure reasons", () => {
  test("a slow site is explained as a timeout", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = new URL(input instanceof Request ? input.url : input.toString());
      if (url.hostname === "cloudflare-dns.com")
        return Response.json({
          Status: 0,
          Answer: [{ name: "x", type: 1, data: "93.184.215.14" }],
        });
      throw new DOMException("timed out", "TimeoutError");
    });
    expect(await verifyDomain("example.com", TOKEN, "meta")).toEqual({
      ok: false,
      reason: "The site took too long to respond",
    });
  });

  test("an unexpected network error is explained plainly", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = new URL(input instanceof Request ? input.url : input.toString());
      if (url.hostname === "cloudflare-dns.com")
        return Response.json({
          Status: 0,
          Answer: [{ name: "x", type: 1, data: "93.184.215.14" }],
        });
      throw new TypeError("connection reset");
    });
    expect(await verifyDomain("example.com", TOKEN, "file")).toEqual({
      ok: false,
      reason: "Could not reach the site",
    });
  });

  test("a DNS outage is explained", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 503 }));
    expect(await verifyDomain("example.com", TOKEN, "dns")).toEqual({
      ok: false,
      reason: "DNS lookup failed (503)",
      transient: true,
    });
  });

  test("a SERVFAIL from the domain's own DNS is not transient", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({ Status: 2 }));
    expect((await verifyDomain("example.com", TOKEN, "dns")).transient).toBeUndefined();
  });

  test("a missing well-known file is explained", async () => {
    const url = `https://example.com${VERIFY_PATH}`;
    fakeNet({
      dns: { "example.com": PUBLIC },
      http: { [url]: () => new Response("nope", { status: 404 }) },
    });
    expect(await verifyDomain("example.com", TOKEN, "file")).toEqual({
      ok: false,
      reason: "The file returned status 404",
    });
  });

  test("the meta tag is described for the user", () => {
    expect(expectedMeta(TOKEN)).toBe(`<meta name="${VERIFY_NAME}" content="${TOKEN}">`);
  });
});

describe("looking everywhere at once", () => {
  const file = `https://example.com${VERIFY_PATH}`;
  const home = "https://example.com/";
  const page =
    (body = "", status = 200) =>
    () =>
      new Response(body, { status });

  test.each([
    ["file", { http: { [file]: page(TOKEN), [home]: page() } }],
    ["meta", { http: { [file]: page("", 404), [home]: page(expectedMeta(TOKEN)) } }],
    [
      "dns",
      { http: { [file]: page("", 404), [home]: page() }, txt: { TXT: [expectedTxt(TOKEN)] } },
    ],
  ])("finds the %s", async (method, { http, ...rest }) => {
    const txt = "txt" in rest ? rest.txt : {};
    fakeNet({ dns: { "example.com": { ...PUBLIC, ...txt } }, http });
    expect(await verifyAnyWay("example.com", TOKEN)).toEqual({ ok: true, method, tried: [] });
  });

  test("says what each way answered when none worked", async () => {
    fakeNet({
      dns: { "example.com": PUBLIC },
      http: { [file]: page("", 404), [home]: page("<html></html>") },
    });
    const r = await verifyAnyWay("example.com", TOKEN);
    expect(r).toMatchObject({ ok: false, transient: false });
    expect(r.reason).toContain("didn't find any proof yet");
    expect(r.tried).toEqual([
      { method: "file", reason: "The file returned status 404" },
      { method: "meta", reason: "The meta tag was not found on your homepage" },
      { method: "dns", reason: expect.stringContaining("TXT record was not found") },
    ]);
  });

  test("a website that can't be reached is called that", async () => {
    fakeNet({ dns: {}, http: {} });
    const r = await verifyAnyWay("example.com", TOKEN);
    expect(r.reason).not.toContain("didn't find");
    expect(r.reason).toBe(r.tried[0]?.reason);
  });
});
