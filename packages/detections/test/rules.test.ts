import { describe, expect, test } from "vitest";
import { normalize } from "../src/decode.ts";
import { RULES } from "../src/rules/catalogue.ts";
import {
  SIGNATURES,
  adminPath,
  isLoginAttempt,
  isWrongPassword,
  loginOutcome,
  signatureHits,
} from "../src/rules/signatures.ts";
import { ev, req } from "./fixtures/events.ts";
import { SIGNATURE_FIXTURES } from "./fixtures/signatures.ts";

describe("catalogue", () => {
  test("31 rules, unique ids, every one explained and mapped", () => {
    expect(RULES).toHaveLength(31);
    expect(new Set(RULES.map((r) => r.id)).size).toBe(31);
    for (const r of RULES) {
      expect(r.explain.simple.length, r.id).toBeGreaterThan(20);
      expect(r.explain.expert.length, r.id).toBeGreaterThan(10);
      expect(r.fixes.length, r.id).toBeGreaterThan(0);
    }
  });

  test("every signature rule has positive and negative fixtures", () => {
    for (const id of Object.keys(SIGNATURES)) {
      expect(SIGNATURE_FIXTURES[id]?.positive.length, id).toBeGreaterThan(0);
      expect(SIGNATURE_FIXTURES[id]?.negative.length, id).toBeGreaterThan(0);
    }
  });
});

describe.each(Object.entries(SIGNATURE_FIXTURES))("%s", (ruleId, { positive, negative }) => {
  test.each(positive.map((p) => [p.label, p.event] as const))("fires: %s", (_label, event) => {
    expect(signatureHits(event).map((h) => h.ruleId)).toContain(ruleId);
  });
  test.each(negative.map((n) => [n.label, n.event] as const))(
    "stays silent: %s",
    (_label, event) => {
      expect(signatureHits(event).map((h) => h.ruleId)).not.toContain(ruleId);
    },
  );
});

describe("signature details", () => {
  test("an exposed sensitive file is critical and a possible success", () => {
    const [hit] = signatureHits(req("/.git/config", "", { status: 200 }));
    expect(hit).toMatchObject({ ruleId: "WEB-007", severity: "critical", possibleSuccess: true });
    const [probe] = signatureHits(req("/.env", "", { status: 404 }));
    expect(probe).toMatchObject({ severity: "medium", possibleSuccess: false });
  });

  test("a site that answers every address with its home page hasn't leaked a file", () => {
    const html = { status: 200, contentType: "text/html" };
    const [spa] = signatureHits(req("/.env", "", html));
    expect(spa).toMatchObject({ severity: "medium", possibleSuccess: false });
    expect(spa?.statusOnly).toBeUndefined();
    // The same answer as plain text or a download is the real file.
    for (const contentType of ["text/plain", "application/octet-stream"]) {
      const [real] = signatureHits(req("/.env", "", { status: 200, contentType }));
      expect(real).toMatchObject({ severity: "critical", possibleSuccess: true });
      expect(real?.statusOnly).toBeUndefined();
    }
    // phpinfo() is a web page, so only the status speaks for it.
    expect(signatureHits(req("/phpinfo.php", "", html))[0]).toMatchObject({
      severity: "critical",
      statusOnly: "medium",
    });
    // Without a media type (server logs), the status is all there is.
    expect(signatureHits(req("/.env", "", { status: 200 }))[0]?.statusOnly).toBe("medium");
  });

  test("a web shell's 200 is only as good as the site's 404", () => {
    expect(signatureHits(req("/uploads/x.php", "", { status: 200 }))[0]).toMatchObject({
      severity: "critical",
      possibleSuccess: true,
      statusOnly: "medium",
    });
  });

  test("facts name where the payload was and show a short sample", () => {
    const [hit] = signatureHits(req("/s", `q=<script>${"x".repeat(200)}</script>`));
    expect(hit?.facts.where).toBe("the query string");
    expect(String(hit?.facts.sample).length).toBeLessThanOrEqual(120);
    expect(signatureHits(req("/<script>alert(1)</script>"))[0]?.facts.where).toBe("the path");
  });

  test("disabled rules are skipped; request rules ignore auth events and vice versa", () => {
    const sqli = req("/p", "id=1' or '1'='1");
    expect(signatureHits(sqli, (id) => id !== "WEB-001")).toEqual([]);
    expect(
      signatureHits(ev({ type: "auth.login.failure", path: "/p", query: "id=1' or '1'='1" })),
    ).toEqual([]);
    expect(signatureHits(ev({ type: "request", tor: true }))).toEqual([]);
  });

  test("benign traffic is silent across every rule", () => {
    for (const e of [
      ev(),
      req("/menu", "table=4"),
      req("/blog/2026/10/hello-world"),
      req("/search", "q=pizza near me"),
    ]) {
      expect(signatureHits(e)).toEqual([]);
    }
  });

  test("admin paths", () => {
    expect(adminPath(req("/wp-admin/"))).toBe("/wp-admin");
    expect(adminPath(req("/Admin/login"))).toBe("/admin");
    expect(adminPath(req("/administration-of-cats"))).toBeNull();
    expect(adminPath(ev({ path: undefined }))).toBeNull();
  });
});

describe("login attempts seen from traffic alone", () => {
  const post = (path: string, query = "", over = {}) =>
    req(path, query, { method: "POST", ...over });

  test.each([
    ["/wp-login.php", ""],
    ["/wp-login.php", "action=login"],
    ["/login", ""],
    ["/account/login/", ""],
    ["/users/sign_in", ""],
    ["/api/auth/signin", ""],
    ["/Login.aspx", ""],
    ["/administrator/index.php", ""],
  ])("POST %s?%s is one", (path, query) => {
    expect(isLoginAttempt(post(path, query))).toBe(true);
  });

  test.each([
    ["/wp-login.php", "action=lostpassword"],
    ["/wp-login.php", "action=register"],
    ["/blog/how-to-login-safely", ""],
    ["/checkout", ""],
    ["/loginhelp", ""],
  ])("POST %s?%s is not", (path, query) => {
    expect(isLoginAttempt(post(path, query))).toBe(false);
  });

  test("reading the login page isn't; a page the connector was told about is", () => {
    expect(isLoginAttempt(req("/login"))).toBe(false);
    expect(isLoginAttempt(post("/members/enter"))).toBe(false);
    expect(isLoginAttempt(post("/members/enter", "", { loginPage: true }))).toBe(true);
    expect(isLoginAttempt(ev({ type: "auth.login.failure", method: "POST" }))).toBe(false);
  });

  test.each([
    ["/wp-login.php", 200, "auth.login.failure"],
    ["/wp-login.php", 302, "auth.login.success"],
    ["/wp-login.php", 403, "auth.login.failure"],
    ["/wp-login.php", 500, null],
    ["/login", 401, "auth.login.failure"],
    ["/login", 429, "auth.login.failure"],
    // Many frameworks redirect either way: we don't guess.
    ["/login", 302, null],
    ["/login", 200, null],
  ])("%s answering %i means %s", (path, status, outcome) => {
    expect(loginOutcome(post(path, "", { status }))).toBe(outcome);
  });

  test.each([
    ["/api/auth/login", 200, "auth.login.success"],
    ["/users/sign_in", 303, "auth.login.success"],
    ["/api/auth/login", 401, "auth.login.failure"],
    ["/api/auth/login", 423, "auth.login.failure"],
    ["/api/auth/login", 500, null],
    // WordPress has its own signs, whatever a security plugin answered before.
    ["/wp-login.php", 200, "auth.login.failure"],
  ])("after a wrong password, %s answering %i means %s", (path, status, outcome) => {
    expect(loginOutcome(post(path, "", { status }), true)).toBe(outcome);
  });

  test("only an answer about the password counts as one: not a lock, a limit or a firewall", () => {
    const said = (status: number, path = "/login") => isWrongPassword(post(path, "", { status }));
    expect([400, 401, 422].every((s) => said(s))).toBe(true);
    expect([200, 302, 403, 423, 429, 500].some((s) => said(s))).toBe(false);
    expect(said(401, "/api/orders")).toBe(false);
  });
});

describe("cost", () => {
  test("no request is slow to judge, whatever it is stuffed with", () => {
    const seeds = [
      "<img ", "<svg on", "<a on ", "<img onerror", "<iframe src", "< img ", "' or ", "'or'",
      " or 1", "or 1 or (", "order by ", "..", "../", "../a", "/..;", ";cat -a ", "|curl -aa ",
      ";curl ", "`id ", "php://x", "data://", "glob://a", "/images/", "/images/a.", "/uploads/",
      "/cgi-bin/../", "/dana-na/", "/wp-admin/admin-ajax.php?", "/solr/admin/cores?", "javascript:",
      "javascript:a.", "onload=a", "{{", "${", "$(", "/*", "%25", "%2525", "&#x3c;", "\\u003c",
      " ", "\n ", "_", "a=", ".env", ".php", "/login",
    ]; // prettier-ignore
    const hostile = seeds.flatMap((s) => [
      req(`/${s.repeat(2048).slice(0, 2047)}`),
      req("/x", s.repeat(1024).slice(0, 1024)),
    ]);
    for (const e of hostile) signatureHits(e);
    const start = performance.now();
    for (const e of hostile) signatureHits(e);
    // A guard against pathological blow-ups (ReDoS), not a benchmark: shared CI
    // runners are far slower, so the bar is loose. Real backtracking is 10-100x worse.
    expect((performance.now() - start) / hostile.length).toBeLessThan(5);
  });
});

describe("decoding", () => {
  test.each([
    ["%253Cscript%253E", "<script>"],
    ["&#x3c;svg&#62;", "<svg>"],
    ["&lt;b&gt;&nbsp;x", "<b> x"],
    ["\\u003cimg\\x3e", "<img>"],
    ["%u003cscript%u003e", "<script>"],
    ["%c0%ae%c0%ae%c0%af", "../"],
    ["UNION/**/SELECT", "union select"],
    ["a+b%20%20c", "a b c"],
    ["x%0d%0aid", "x\nid"],
    ["&bogus; &#0; %ZZ", "&bogus; %zz"],
    ["\\u{1F600}", "😀"],
  ])("%s -> %j", (raw, out) => {
    expect(normalize(raw)).toBe(out);
  });

  test("inputs are capped", () => {
    expect(normalize("a".repeat(20_000)).length).toBe(8_192);
  });
});
