import { describe, expect, test } from "vitest";
import { normalize } from "../src/decode.ts";
import { RULES } from "../src/rules/catalogue.ts";
import { SIGNATURES, adminPath, signatureHits } from "../src/rules/signatures.ts";
import { ev, req } from "./fixtures/events.ts";
import { SIGNATURE_FIXTURES } from "./fixtures/signatures.ts";

describe("catalogue", () => {
  test("30 rules, unique ids, every one explained and mapped", () => {
    expect(RULES).toHaveLength(30);
    expect(new Set(RULES.map((r) => r.id)).size).toBe(30);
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
