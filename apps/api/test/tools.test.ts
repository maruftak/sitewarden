import { describe, expect, test, vi } from "vitest";
import { call, net, ORIGIN } from "./harness.ts";

const SITE = "https://site.test";
const tool = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  call(`/api/tools/${path}`, { body, headers: { origin: SITE, ...headers } });

/** Make one upstream host unreachable for the rest of the test. */
function down(hostname: string) {
  const real = vi.mocked(fetch).getMockImplementation();
  vi.mocked(fetch).mockImplementation(async (input, init) => {
    if (new URL(new Request(input, init).url).hostname === hostname) throw new TypeError("down");
    return real ? real(input, init) : Response.error();
  });
}

function website(host: string, headers: Record<string, string> = {}, redirect = true) {
  net.dns[host] = { A: ["93.184.216.34"] };
  net.http[`https://${host}/`] = () => new Response("<html></html>", { headers });
  net.http[`http://${host}/`] = () =>
    redirect
      ? new Response(null, { status: 301, headers: { location: `https://${host}/` } })
      : new Response("plain");
}

describe("free tools", () => {
  test("security headers: findings and a grade, for the marketing site only", async () => {
    website("shop.example.com", { "x-content-type-options": "nosniff", server: "nginx/1.18.0" });
    const res = await tool("headers", {
      host: "https://shop.example.com/menu?x=1",
      turnstile: "pass",
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBe(SITE);
    const body = (await res.json()) as { host: string; grade: string; findings: { id: string }[] };
    expect(body.host).toBe("shop.example.com");
    expect(body.findings.map((f) => f.id)).toEqual(
      expect.arrayContaining(["hsts", "csp", "framing", "versions"]),
    );
    expect(body.findings.some((f) => f.id === "https-redirect")).toBe(false);
    expect(body.grade).toMatch(/^[A-F]$/);

    const elsewhere = await tool(
      "headers",
      { host: "shop.example.com", turnstile: "pass" },
      { origin: "https://evil.test" },
    );
    expect(elsewhere.status).toBe(403);
    expect((await tool("headers", { host: "shop.example.com", turnstile: "fail" })).status).toBe(
      400,
    );
    expect((await tool("headers", { host: "not a host", turnstile: "pass" })).status).toBe(400);
    expect((await tool("headers", { host: "nowhere.example.com", turnstile: "pass" })).status).toBe(
      422,
    );
  });

  test("preflight answers only the marketing origin", async () => {
    const ok = await call("/api/tools/headers", { method: "OPTIONS", headers: { origin: SITE } });
    expect(ok.status).toBe(204);
    expect(ok.headers.get("access-control-allow-origin")).toBe(SITE);
    const other = await call("/api/tools/headers", {
      method: "OPTIONS",
      headers: { origin: "https://evil.test" },
    });
    expect(other.headers.get("access-control-allow-origin")).toBeNull();
  });

  test("certificate from the public logs", async () => {
    net.http["https://crt.sh/?q=shop.example.com&output=json&exclude=expired"] = () =>
      Response.json([
        {
          name_value: "shop.example.com",
          not_before: "2026-01-01T00:00:00",
          not_after: "2099-01-01T00:00:00",
          issuer_name: "C=US, O=Let's Encrypt, CN=R11",
        },
      ]);
    const res = await tool("ssl", { host: "shop.example.com", turnstile: "pass" });
    expect(await res.json()).toMatchObject({
      host: "shop.example.com",
      issuer: "C=US, O=Let's Encrypt, CN=R11",
      names: ["shop.example.com"],
    });
    net.http["https://crt.sh/?q=shop.example.com&output=json&exclude=expired"] = () =>
      Response.json([]);
    expect((await tool("ssl", { host: "shop.example.com", turnstile: "pass" })).status).toBe(404);
  });

  test("certificate from Cert Spotter when crt.sh is down, and an honest answer when both are", async () => {
    const crt = "https://crt.sh/?q=shop.example.com&output=json&exclude=expired";
    const spotter =
      "https://api.certspotter.com/v1/issuances?domain=shop.example.com&match_wildcards=true&expand=dns_names&expand=issuer";
    net.http[crt] = () => new Response("<html>502 Bad Gateway</html>", { status: 502 });
    net.http[spotter] = () =>
      Response.json([
        {
          dns_names: ["shop.example.com"],
          issuer: { name: "C=US, O=Let's Encrypt, CN=YR2" },
          not_before: "2026-08-22T22:37:53Z",
          not_after: "2099-11-20T22:37:52Z",
          revoked: false,
        },
      ]);
    const res = await tool("ssl", { host: "shop.example.com", turnstile: "pass" });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ issuer: "C=US, O=Let's Encrypt, CN=YR2" });

    net.http[spotter] = () => new Response("busy", { status: 503 });
    const down = await tool("ssl", { host: "shop.example.com", turnstile: "pass" });
    expect(down.status).toBe(503);
    expect(await down.json()).toMatchObject({ code: "logs_unavailable" });
  });

  test("email security from public DNS", async () => {
    net.dns["shop.example.com"] = { TXT: ["v=spf1 include:_spf.example.net ~all"] };
    net.dns["_dmarc.shop.example.com"] = { TXT: ["v=DMARC1; p=none"] };
    net.dns["google._domainkey.shop.example.com"] = { TXT: ["v=DKIM1; p=MIIB"] };
    const res = await tool("email", { host: "www.shop.example.com", turnstile: "pass" });
    const body = (await res.json()) as {
      domain: string;
      records: { dkim: string[] };
      findings: { id: string }[];
    };
    expect(body.domain).toBe("shop.example.com");
    expect(body.records.dkim).toEqual(["google"]);
    expect(body.findings.map((f) => f.id)).toEqual(["dmarc-none"]);
  });

  test("AI crawler rules in robots.txt", async () => {
    website("blog.example.com");
    net.http["https://blog.example.com/robots.txt"] = () =>
      new Response("User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nAllow: /\n");
    const res = await tool("robots", { host: "blog.example.com", turnstile: "pass" });
    const body = (await res.json()) as {
      found: boolean;
      crawlers: { agent: string; allowed: boolean }[];
    };
    expect(body.found).toBe(true);
    expect(body.crawlers.find((c) => c.agent === "GPTBot")?.allowed).toBe(false);
    expect(body.crawlers.find((c) => c.agent === "ClaudeBot")?.allowed).toBe(true);

    website("bare.example.com");
    net.http["https://bare.example.com/robots.txt"] = () => new Response("nope", { status: 404 });
    const bare = (await (
      await tool("robots", { host: "bare.example.com", turnstile: "pass" })
    ).json()) as {
      found: boolean;
    };
    expect(bare.found).toBe(false);
    expect((await tool("robots", { host: "gone.example.com", turnstile: "pass" })).status).toBe(
      422,
    );
  });

  test("user agent lookup needs no network", async () => {
    const gpt = await tool("user-agent", {
      userAgent:
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.1; +https://openai.com/gptbot",
    });
    expect(await gpt.json()).toMatchObject({ aiCrawler: true });
    const google = await tool("user-agent", {
      userAgent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    });
    const g = (await google.json()) as { verifiableBy: string[] };
    expect(g.verifiableBy.length).toBeGreaterThan(0);
  });

  test("a Turnstile outage refuses the check", async () => {
    down("turnstile.test");
    const res = await tool("headers", { host: "shop.example.com", turnstile: "pass" });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: "captcha" });
  });

  test("a DNS outage reads as no records rather than an error", async () => {
    down("cloudflare-dns.com");
    const res = await tool("email", { host: "shop.example.com", turnstile: "pass" });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ records: { spf: null, dmarc: null, dkim: [] } });
  });

  test("the app itself may call the tools, without a CORS grant", async () => {
    // https only: the plain-http probe fails, so no redirect verdict is given.
    net.dns["tls.example.com"] = { A: ["93.184.216.34"] };
    net.http["https://tls.example.com/"] = () => new Response("<html></html>");
    const res = await tool(
      "headers",
      { host: "tls.example.com", turnstile: "pass" },
      { origin: ORIGIN },
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBeNull();
    const body = (await res.json()) as { findings: { id: string }[] };
    expect(body.findings.some((f) => f.id === "https-redirect")).toBe(false);
  });

  test("thirty checks an hour per address", async () => {
    const ip = { "cf-connecting-ip": "198.51.100.77" };
    for (let i = 0; i < 30; i++) await tool("user-agent", { userAgent: "x" }, ip);
    expect((await tool("user-agent", { userAgent: "x" }, ip)).status).toBe(429);
  });
});
