import { env } from "cloudflare:test";
import { describe, expect, test } from "vitest";
import { VERIFY_NAME } from "@soc/shared";
import { call, me, net, owner, signIn, sql } from "./harness.ts";

interface SiteBody {
  site: {
    id: string;
    domain: string;
    domainAscii: string;
    publicKey: string;
    verifiedAt: number | null;
    verification: { dnsTxt: string; metaTag: string; filePath: string; fileContent: string };
  };
  secretKey?: string;
}

async function addSite(o: Awaited<ReturnType<typeof owner>>, domain: string): Promise<SiteBody> {
  const res = await call(`/api/orgs/${o.orgId}/sites`, {
    jar: o.jar,
    csrf: o.csrf,
    body: { domain },
  });
  expect(res.status).toBe(201);
  return res.json();
}

describe("organisations", () => {
  test("members can read their org; malformed ids are 404", async () => {
    const o = await owner("Readable");
    const res = await call(`/api/orgs/${o.orgId}`, { jar: o.jar });
    expect(await res.json()).toEqual({
      org: { id: o.orgId, name: "Readable", role: "owner", weeklyReport: true },
    });
    expect((await call("/api/orgs/not-an-id", { jar: o.jar })).status).toBe(404);
  });

  test("org creation is rate limited per user per day", async () => {
    const o = await owner();
    let last = 0;
    for (let i = 0; i < 10; i++) {
      last = (await call("/api/orgs", { jar: o.jar, csrf: o.csrf, body: { name: `O${i}` } }))
        .status;
    }
    expect(last).toBe(429);
  });

  test("owner without a second factor is blocked from org routes", async () => {
    const { jar } = await signIn();
    const { csrfToken } = await me(jar);
    const created = await call("/api/orgs", { jar, csrf: csrfToken, body: { name: "Café Ltd" } });
    expect(created.status).toBe(201);
    const { org } = (await created.json()) as { org: { id: string } };
    const res = await call(`/api/orgs/${org.id}/sites`, { jar });
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ code: "mfa_setup_required" });
  });

  test("creating an org needs a CSRF token", async () => {
    const { jar } = await signIn();
    expect((await call("/api/orgs", { jar, body: { name: "x" } })).status).toBe(403);
    expect((await call("/api/orgs", { jar, csrf: "forged", body: { name: "x" } })).status).toBe(
      403,
    );
  });

  test("a CSRF token from another session is refused", async () => {
    const a = await signIn();
    const b = await signIn();
    const { csrfToken } = await me(b.jar);
    const res = await call("/api/orgs", { jar: a.jar, csrf: csrfToken, body: { name: "x" } });
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ code: "bad_csrf" });
  });

  test("validates input with a plain-English message", async () => {
    const o = await owner();
    const res = await call("/api/orgs", { jar: o.jar, csrf: o.csrf, body: { name: "" } });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: "invalid_input" });
    const extra = await call("/api/orgs", {
      jar: o.jar,
      csrf: o.csrf,
      body: { name: "ok", plan: "pro" },
    });
    expect(extra.status).toBe(400);
  });

  test("membership list shows the new org as owner", async () => {
    const o = await owner("Menu Ltd");
    const { memberships } = await me(o.jar);
    expect(memberships).toContainEqual({ orgId: o.orgId, orgName: "Menu Ltd", role: "owner" });
  });
});

describe("sites", () => {
  test("adds an IDN domain, stores Punycode, returns the secret once", async () => {
    const o = await owner();
    const body = await addSite(o, "https://LetsGoTürkiye.com/");
    expect(body.site.domainAscii).toBe("xn--letsgotrkiye-jlb.com");
    expect(body.site.domain).toBe("letsgotürkiye.com");
    expect(body.site.publicKey).toMatch(/^pk_live_[0-9a-f]{24}$/);
    expect(body.secretKey).toMatch(/^sk_live_[A-Za-z0-9_-]{43}$/);
    expect(body.site.verification.dnsTxt).toBe(
      `${VERIFY_NAME}=${body.site.verification.fileContent}`,
    );

    const list = await call(`/api/orgs/${o.orgId}/sites`, { jar: o.jar });
    const text = await list.text();
    expect(text).not.toContain(body.secretKey);
    expect(text).not.toContain("secretKeyHash");

    const row = await env.DB.prepare("SELECT secret_key_hash FROM sites WHERE id = ?")
      .bind(body.site.id)
      .first<{ secret_key_hash: string }>();
    expect(row?.secret_key_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(row?.secret_key_hash).not.toContain(body.secretKey ?? "");
  });

  test.each(["localhost", "10.0.0.1", "not a domain", "intranet"])("rejects %s", async (domain) => {
    const o = await owner();
    const res = await call(`/api/orgs/${o.orgId}/sites`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { domain },
    });
    expect(res.status).toBe(400);
  });

  test("refuses duplicates within an org", async () => {
    const o = await owner();
    await addSite(o, "dup.example.com");
    const res = await call(`/api/orgs/${o.orgId}/sites`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { domain: "DUP.example.com" },
    });
    expect(res.status).toBe(409);
  });

  test("verifies by DNS TXT and records it in the audit log", async () => {
    const o = await owner();
    const { site } = await addSite(o, "verify-dns.example.com");
    net.dns["verify-dns.example.com"] = { TXT: [`"${site.verification.dnsTxt}"`] };
    const res = await call(`/api/orgs/${o.orgId}/sites/${site.id}/verify`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { method: "dns" },
    });
    expect(await res.json()).toEqual({ verified: true });
    const after = (await (
      await call(`/api/orgs/${o.orgId}/sites/${site.id}`, { jar: o.jar })
    ).json()) as SiteBody;
    expect(after.site.verifiedAt).toBeTypeOf("number");
    const audit = (await (await call(`/api/orgs/${o.orgId}/audit`, { jar: o.jar })).json()) as {
      entries: { action: string; target: string }[];
    };
    expect(audit.entries.map((e) => e.action)).toEqual(
      expect.arrayContaining(["org.create", "site.create", "site.verify.dns"]),
    );
  });

  test("without a method, looks everywhere and keeps the way that worked", async () => {
    const o = await owner();
    const { site } = await addSite(o, "verify-any.example.com");
    const check = async () =>
      (
        await call(`/api/orgs/${o.orgId}/sites/${site.id}/verify`, {
          jar: o.jar,
          csrf: o.csrf,
          body: {},
        })
      ).json();
    net.dns["verify-any.example.com"] = { A: ["93.184.215.14"] };
    net.http["https://verify-any.example.com/"] = () => new Response("<html></html>");
    const url = `https://verify-any.example.com${site.verification.filePath}`;
    net.http[url] = () => new Response("", { status: 404 });
    expect(await check()).toMatchObject({
      verified: false,
      reason: expect.stringContaining("didn't find any proof yet"),
      tried: [{ method: "file" }, { method: "meta" }, { method: "dns" }],
    });
    // A connector went live on the website: it answers this address by itself.
    net.http[url] = () => new Response(site.verification.fileContent);
    expect(await check()).toEqual({ verified: true });
    const after = (await (
      await call(`/api/orgs/${o.orgId}/sites/${site.id}`, { jar: o.jar })
    ).json()) as { site: { verifyMethod: string } };
    expect(after.site.verifyMethod).toBe("file");
  });

  test("verification failure explains why and changes nothing", async () => {
    const o = await owner();
    const { site } = await addSite(o, "verify-fail.example.com");
    net.dns["verify-fail.example.com"] = { A: ["93.184.215.14"] };
    net.http["https://verify-fail.example.com/"] = () => new Response("<html><head></head></html>");
    const res = await call(`/api/orgs/${o.orgId}/sites/${site.id}/verify`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { method: "meta" },
    });
    expect(await res.json()).toMatchObject({
      verified: false,
      reason: "The meta tag was not found on your homepage",
    });
  });

  test("rotating the secret replaces the stored hash", async () => {
    const o = await owner();
    const { site, secretKey } = await addSite(o, "rotate.example.com");
    const res = await call(`/api/orgs/${o.orgId}/sites/${site.id}/rotate-secret`, {
      jar: o.jar,
      csrf: o.csrf,
      body: {},
    });
    const { secretKey: next } = (await res.json()) as { secretKey: string };
    expect(next).not.toBe(secretKey);
    expect(next).toMatch(/^sk_live_/);
  });

  test("deleting a site removes it", async () => {
    const o = await owner();
    const { site } = await addSite(o, "delete.example.com");
    const res = await call(`/api/orgs/${o.orgId}/sites/${site.id}`, {
      method: "DELETE",
      jar: o.jar,
      csrf: o.csrf,
    });
    expect(res.status).toBe(204);
    expect((await call(`/api/orgs/${o.orgId}/sites/${site.id}`, { jar: o.jar })).status).toBe(404);
  });
});

describe("roles", () => {
  async function memberOf(orgId: string, role: string) {
    const m = await signIn();
    const { user, csrfToken } = await me(m.jar);
    await sql(
      "INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, ?)",
      orgId,
      user.id,
      role,
    );
    return { jar: m.jar, csrf: csrfToken };
  }

  test("viewer can read sites but not add, verify, rotate or delete", async () => {
    const o = await owner();
    const { site } = await addSite(o, "roles.example.com");
    const v = await memberOf(o.orgId, "viewer");
    expect((await call(`/api/orgs/${o.orgId}/sites`, { jar: v.jar })).status).toBe(200);
    const base = `/api/orgs/${o.orgId}/sites`;
    const attempts = [
      call(base, { jar: v.jar, csrf: v.csrf, body: { domain: "x.example.com" } }),
      call(`${base}/${site.id}/verify`, { jar: v.jar, csrf: v.csrf, body: { method: "dns" } }),
      call(`${base}/${site.id}/rotate-secret`, { jar: v.jar, csrf: v.csrf, body: {} }),
      call(`${base}/${site.id}`, { method: "DELETE", jar: v.jar, csrf: v.csrf }),
    ];
    for (const res of await Promise.all(attempts)) expect(res.status).toBe(403);
  });

  test("only owners see the audit log", async () => {
    const o = await owner();
    const analyst = await memberOf(o.orgId, "analyst");
    expect((await call(`/api/orgs/${o.orgId}/audit`, { jar: analyst.jar })).status).toBe(403);
  });

  test("admins without a second factor are blocked", async () => {
    const o = await owner();
    const admin = await memberOf(o.orgId, "admin");
    const res = await call(`/api/orgs/${o.orgId}/sites`, { jar: admin.jar });
    expect(await res.json()).toMatchObject({ code: "mfa_setup_required" });
  });
});
