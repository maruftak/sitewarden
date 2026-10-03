import { afterEach, describe, expect, test, vi } from "vitest";
import { VERIFY_NAME } from "@soc/shared";
import { expectedMeta, expectedTxt, verifyDomain, WELL_KNOWN_PATH } from "../src/verify.ts";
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
      reason: "Domain resolves to a private address",
    });
  });
});

describe("file", () => {
  const url = `https://example.com${WELL_KNOWN_PATH}`;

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
