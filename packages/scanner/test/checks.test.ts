import { describe, expect, test } from "vitest";
import {
  aiCrawlerVerdicts,
  allowed,
  certificate,
  cookieFlags,
  emailSecurity,
  EXPOSED_FILES,
  exposedFile,
  grade,
  httpsRedirect,
  parseRobots,
  score,
  securityHeaders,
  versionDisclosure,
  missingPages,
} from "../src/index.ts";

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

describe("robots.txt", () => {
  test("groups, wildcards and the longest rule", () => {
    const text = [
      "# comment",
      "User-agent: GPTBot",
      "User-agent: CCBot",
      "Disallow: /",
      "",
      "User-agent: ClaudeBot",
      "Disallow: /private",
      "Allow: /private/ok$",
      "",
      "User-agent: *",
      "Disallow: /admin*",
      "Disallow:",
      "Sitemap: https://x.example/sitemap.xml",
    ].join("\n");
    const groups = parseRobots(text);
    expect(groups.map((g) => g.agents)).toEqual([["gptbot", "ccbot"], ["claudebot"], ["*"]]);
    const claude = groups[1];
    expect(allowed(claude, "/private/x")).toBe(false);
    expect(allowed(claude, "/private/ok")).toBe(true);
    expect(allowed(claude, "/private/ok/more")).toBe(false);
    expect(allowed(groups[2], "/admin/login")).toBe(false);
    expect(allowed(undefined, "/")).toBe(true);
    const verdicts = aiCrawlerVerdicts(text);
    expect(verdicts.find((v) => v.agent === "GPTBot")).toEqual({
      agent: "GPTBot",
      allowed: false,
      group: "GPTBot",
    });
    expect(verdicts.find((v) => v.agent === "ClaudeBot")?.allowed).toBe(true);
    expect(verdicts.find((v) => v.agent === "PerplexityBot")).toMatchObject({
      allowed: true,
      group: "*",
    });
    expect(aiCrawlerVerdicts("").every((v) => v.allowed && v.group === "none")).toBe(true);
    // Rules before any user-agent line belong to no group.
    expect(parseRobots("Disallow: /\nCrawl-delay: 5")).toEqual([]);
  });
});

test("only a 200 for a made-up page is worth mentioning, and it costs no points", () => {
  expect(missingPages(404)).toEqual([]);
  expect(missingPages(null)).toEqual([]);
  const found = missingPages(200);
  expect(found).toMatchObject([{ id: "soft-404", severity: "info" }]);
  expect(score(found)).toBe(100);
});
