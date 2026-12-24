/**
 * The WordPress plugin on a real WordPress, over HTTP, delivering to a service
 * as strict as the real one. Needs a WordPress to run against:
 *
 *   connectors/wordpress/tests/setup.sh     # clones WordPress, prints what to export
 *   WORDPRESS_URL=… WORDPRESS_DIR=… pnpm --filter @soc/connectors test
 */
import { createHash, createHmac } from "node:crypto";
import { request } from "node:http";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import type { ServerEvent } from "@soc/shared";
import { StandIn } from "./ingest.ts";

const URL_ = process.env.WORDPRESS_URL ?? "";
const run = describe.skipIf(!URL_);
if (!URL_ && process.env.CI && process.env.WORDPRESS_REQUIRED)
  throw new Error("WORDPRESS_URL is not set");

/** A browser: keeps cookies, never follows redirects by itself. */
class Browser {
  private jar = new Map<string, string>([["wordpress_test_cookie", "WP%20Cookie%20check"]]);
  constructor(private readonly ip: string) {}

  async open(path: string, form?: Record<string, string>, extra: Record<string, string> = {}) {
    const res = await fetch(URL_ + path, {
      method: form ? "POST" : "GET",
      redirect: "manual",
      headers: {
        "x-forwarded-for": this.ip,
        "user-agent": "Mozilla/5.0 (test browser)",
        cookie: [...this.jar].map(([k, v]) => `${k}=${v}`).join("; "),
        ...extra,
      },
      ...(form ? { body: new URLSearchParams(form) } : {}),
    });
    for (const c of res.headers.getSetCookie()) {
      const [, name = "", value = ""] = /^([^=]+)=([^;]*)/.exec(c) ?? [];
      if (/expires=\w+, \d+[ -]\w+[ -](19|200)/i.test(c) || value === "%20") this.jar.delete(name);
      else this.jar.set(name, value);
    }
    return { status: res.status, headers: res.headers, text: await res.text() };
  }

  login(user: string, password: string) {
    return this.open("/wp-login.php", { log: user, pwd: password, testcookie: "1" });
  }

  async button(name: string, form: Record<string, string> = {}) {
    const page = await this.open("/wp-admin/options-general.php?page=sitewarden");
    const nonce = /name="_wpnonce" value="([^"]+)"/.exec(page.text)?.[1] ?? "";
    const res = await this.open("/wp-admin/admin-post.php", {
      action: "sitewarden_save",
      do: name,
      _wpnonce: nonce,
      ...form,
    });
    return this.open((res.headers.get("location") ?? "").replace(URL_, ""));
  }

  async rest(method: string, path: string, body: unknown) {
    const nonce = (await this.open("/wp-admin/admin-ajax.php?action=rest-nonce")).text;
    const res = await fetch(`${URL_}/wp-json/wp/v2${path}`, {
      method,
      headers: {
        "content-type": "application/json",
        "x-wp-nonce": nonce,
        "x-forwarded-for": this.ip,
        cookie: [...this.jar].map(([k, v]) => `${k}=${v}`).join("; "),
      },
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  }
}

/** A request exactly as written: fetch() would tidy it up first. */
const raw = (path: string, ip: string) =>
  new Promise<number>((done, fail) => {
    const { hostname, port } = new URL(URL_);
    request({ hostname, port, path, headers: { "x-forwarded-for": ip } }, (res) => {
      res.resume().on("end", () => done(res.statusCode ?? 0));
    })
      .on("error", fail)
      .end();
  });

const helper = async (what: string) =>
  (await (await fetch(`${URL_}/?sitewarden_test=${what}`)).json()) as {
    status: Record<string, unknown> | false;
    waiting: number;
    options: string[];
    table: boolean;
    cron: boolean;
  };

const words = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/&#0?39;/g, "'")
    .replace(/\s+/g, " ");

run("the WordPress plugin", { timeout: 60_000 }, () => {
  const service = new StandIn();
  const admin = new Browser("198.51.100.1");
  const hash = (login: string) =>
    createHmac("sha256", createHash("sha256").update(service.secretKey).digest("hex"))
      .update(`id:v1:${login}`)
      .digest("hex");
  /** Does something, then waits for the events it should cause. */
  const after = async (
    act: () => Promise<unknown>,
    found: (e: ServerEvent) => boolean,
    what = "an event",
  ): Promise<ServerEvent> => {
    const from = service.events.length;
    await helper("release");
    await act();
    const match = () => service.events.slice(from).find(found);
    // What isn't sent with the request itself goes with the next one.
    for (let i = 0; i < 20 && !match(); i++) {
      await helper("release");
      await new Browser("198.51.100.99").open("/?nudge=<script>");
      await new Promise((r) => setTimeout(r, 200));
    }
    const e = match();
    if (!e) throw new Error(`No ${what}: ${JSON.stringify(service.events.slice(from))}`);
    return e;
  };

  beforeAll(async () => {
    await service.start();
    expect((await admin.login("boss", "correct-horse")).status).toBe(302);
    await admin.rest("POST", "/plugins/sitewarden/sitewarden", { status: "active" });
    await admin.button("disconnect");
  });
  afterAll(() => service.stop());

  test("asks for a code and refuses a broken one", async () => {
    const page = await admin.button("connect", { code: service.code.slice(0, -5) });
    expect(words(page.text)).toContain("That isn't a complete connection code");
    expect(service.refused).toEqual([]);
  });

  test("only an administrator with a fresh form can change anything", async () => {
    const forged = await admin.open("/wp-admin/admin-post.php", {
      action: "sitewarden_save",
      do: "connect",
      code: service.code,
    });
    expect(forged.status).toBe(403);
    await new Browser("198.51.100.2").open("/wp-admin/admin-post.php", {
      action: "sitewarden_save",
      do: "connect",
      code: service.code,
    });
    expect((await helper("state")).options).not.toContain("sitewarden_status");
  });

  test("connects, says when ownership isn't confirmed yet, and proves it", async () => {
    service.mood = "unverified";
    const page = await admin.button("connect", { code: service.code });
    expect(words(page.text)).toContain("SiteWarden needs to confirm this website is yours");
    expect(page.text).not.toContain(service.secretKey);
    expect(page.text).not.toContain(service.code);

    const proof = await new Browser("192.0.2.1").open("/.well-known/sitewarden-verify.txt");
    expect([proof.status, proof.text]).toEqual([200, service.verifyToken]);
    const home = await new Browser("192.0.2.1").open("/");
    expect(home.text).toContain(`<meta name="sitewarden-verify" content="${service.verifyToken}">`);
    const other = await new Browser("192.0.2.1").open("/sample-page/");
    expect(other.text).not.toContain(service.verifyToken);

    service.mood = "ok";
    expect(words((await admin.button("check")).text)).toContain("Status Connected");
  });

  test("a visit", async () => {
    const e = await after(
      () => new Browser("203.0.113.5").open("/sample-page/"),
      (x) => x.path === "/sample-page/" && x.ip === "203.0.113.5",
    );
    expect(e).toMatchObject({
      type: "request",
      method: "GET",
      status: 200,
      contentType: "text/html",
      ua: "Mozilla/5.0 (test browser)",
    });
    expect(Math.abs(Date.now() - e.ts)).toBeLessThan(30_000);
    expect(service.deliveries.at(-1)?.source).toBe("wordpress");
  });

  test("an attack, exactly as sent, without the private parts", async () => {
    const query = "id=1'+UNION+SELECT+1,2--+-&password=hunter2&name=\\x";
    const e = await after(
      () => raw(`/?${query}`, "203.0.113.6"),
      (x) => x.ip === "203.0.113.6",
    );
    expect(e.query).toBe("id=1'+UNION+SELECT+1,2--+-&password=[REDACTED]&name=\\x");
    const path = "/wp-content/plugins/none/../../../../etc/passwd%00.php";
    const missing = await after(
      () => raw(`${path}?f=%2e%2e/`, "203.0.113.40"),
      (x) => x.ip === "203.0.113.40",
    ).catch(() => null);
    // Some web servers refuse such a path before WordPress sees it.
    if (missing) expect(missing.path).toBe(path);
  });

  test("password guessing: the account is recognisable, the name isn't sent", async () => {
    const guess = await after(
      () => new Browser("203.0.113.7").login("boss", "wrong"),
      (x) => x.type === "auth.login.failure",
    );
    expect(guess).toMatchObject({
      ip: "203.0.113.7",
      identifierHash: hash("boss"),
      identifierHint: "b***",
      reason: "incorrect_password",
    });
    const byEmail = await after(
      () => new Browser("203.0.113.8").login("Boss@example.com", "wrong"),
      (x) => x.type === "auth.login.failure" && x.ip === "203.0.113.8",
    );
    expect(byEmail.identifierHash).toBe(hash("boss"));
    const nobody = await after(
      () => new Browser("203.0.113.9").login("nobody", "wrong"),
      (x) => x.type === "auth.login.failure" && x.ip === "203.0.113.9",
    );
    expect(nobody).toMatchObject({ identifierHash: hash("nobody"), reason: "invalid_username" });
    expect(JSON.stringify(service.events)).not.toMatch(/boss|nobody|example\.com|wrong/i);
  });

  test("the other ways in: XML-RPC and application passwords", async () => {
    const xml =
      "<?xml version='1.0'?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value>boss</value></param><param><value>nope</value></param></params></methodCall>";
    await after(
      () =>
        fetch(`${URL_}/xmlrpc.php`, {
          method: "POST",
          body: xml,
          headers: { "content-type": "text/xml", "x-forwarded-for": "203.0.113.10" },
        }),
      (x) => x.type === "auth.login.failure" && x.ip === "203.0.113.10",
    );
    // WordPress looks at application passwords only once somebody has made one.
    await admin.rest("POST", "/users/me/application-passwords", { name: `test ${Date.now()}` });
    const app = await after(
      () =>
        fetch(`${URL_}/wp-json/wp/v2/users/me`, {
          headers: {
            authorization: `Basic ${Buffer.from("boss:nope").toString("base64")}`,
            "x-forwarded-for": "203.0.113.11",
          },
        }),
      (x) => x.type === "auth.login.failure" && x.ip === "203.0.113.11",
    );
    expect(app.reason).toMatch(/^app password/);
  });

  test("a real sign-in, once", async () => {
    const from = service.events.length;
    const b = new Browser("203.0.113.12");
    const e = await after(
      () => b.login("boss", "correct-horse"),
      (x) => x.type === "auth.login.success",
    );
    expect(e).toMatchObject({ ip: "203.0.113.12", identifierHash: hash("boss") });
    await after(
      () => b.open("/wp-admin/profile.php"),
      (x) => x.path === "/wp-admin/profile.php",
    );
    const logins = service.events.slice(from).filter((x) => x.type === "auth.login.success");
    expect(logins).toHaveLength(1);
  });

  test("changes attackers make: a new administrator, a plugin, open registration", async () => {
    const name = `eve${Date.now()}`;
    const created = await after(
      () =>
        admin.rest("POST", "/users", {
          username: name,
          email: `${name}@example.com`,
          password: "pw-123456789-x",
          roles: ["administrator"],
        }),
      (x) => x.type === "account.role_changed",
    );
    expect(created).toMatchObject({
      reason: "administrator",
      identifierHash: hash(name),
      ip: "198.51.100.1",
    });
    expect(service.events.some((x) => x.type === "account.created")).toBe(true);

    const plugins = (await (
      await fetch(`${URL_}/wp-json/wp/v2/plugins`, { method: "GET" })
    ).json()) as unknown;
    expect(plugins).toMatchObject({ code: "rest_cannot_view_plugins" });
    const on = await after(
      () => admin.rest("POST", "/plugins/hello", { status: "active" }),
      (x) => x.type === "admin.action",
    );
    expect(on).toMatchObject({ reason: "plugin activated: hello", identifierHash: hash("boss") });
    const off = await after(
      () => admin.rest("POST", "/plugins/hello", { status: "inactive" }),
      (x) => x.type === "admin.action",
    );
    expect(off.reason).toBe("switched off: hello");
  });

  test("an administrator written straight into the database", async () => {
    await helper("tick");
    const from = service.events.length;
    await helper("hidden-admin");
    await helper("tick");
    await service.until("the hidden administrator", (all) =>
      all.slice(from).some((x) => x.reason === "administrator added outside WordPress"),
    );
    const again = service.events.length;
    await helper("tick");
    await helper("tick");
    expect(
      service.events.slice(again).filter((x) => x.type === "account.role_changed"),
    ).toHaveLength(0);
  });

  test("refuses visitors on the block list, unless they're allowed", async () => {
    const ip = "203.0.113.66";
    service.lists = [
      { kind: "block", match: "cidr", value: "203.0.113.64/29" },
      { kind: "allow", match: "ip", value: "203.0.113.67" },
      { kind: "block", match: "user_agent", value: "EvilBot" },
      { kind: "block", match: "cidr", value: "127.0.0.0/8" },
    ];
    expect((await new Browser(ip).open("/")).status).toBe(200);
    expect(words((await admin.button("options", { block: "1" })).text)).toContain("Saved.");
    const e = await after(
      async () => {
        const refused = await new Browser(ip).open("/");
        expect([refused.status, refused.text]).toEqual([403, "Access refused."]);
        expect(refused.headers.get("cache-control")).toContain("no-store");
      },
      (x) => x.ip === ip && x.status === 403,
    );
    expect(e.path).toBe("/");
    expect((await new Browser("203.0.113.67").open("/")).status).toBe(200);
    expect((await new Browser("203.0.113.90").open("/")).status).toBe(200);
    const bot = await new Browser("203.0.113.91").open("/", undefined, {
      "user-agent": "Mozilla evilbot/2",
    });
    expect(bot.status).toBe(403);
    // This computer's own address is a proxy here: never refused, whatever the list says.
    expect((await fetch(`${URL_}/`)).status).toBe(200);
    await admin.button("options");
    expect((await new Browser(ip).open("/")).status).toBe(200);
  });

  test("the service is down: the site doesn't notice, and nothing is lost", async () => {
    service.mood = "down";
    await helper("release");
    const t = Date.now();
    expect((await new Browser("203.0.113.20").open("/?a=<b>")).status).toBe(200);
    expect(Date.now() - t).toBeLessThan(4_000);
    for (let i = 0; i < 40 && !service.refused.includes("down"); i++)
      await new Promise((r) => setTimeout(r, 100));
    for (let i = 0; i < 20 && !(await helper("state")).waiting; i++)
      await new Promise((r) => setTimeout(r, 100));
    expect((await helper("state")).waiting).toBeGreaterThan(0);
    service.mood = "ok";
    await helper("tick");
    await service.until("what was kept", (all) => all.some((x) => x.ip === "203.0.113.20"));
    await helper("tick");
    expect((await helper("state")).waiting).toBe(0);
  });

  test("a server whose clock is two hours slow", async () => {
    service.clockAhead = 7_200_000;
    await admin.button("check");
    const e = await after(
      () => new Browser("203.0.113.21").open("/?q=<x>"),
      (x) => x.ip === "203.0.113.21",
    );
    expect(Math.abs(e.ts - (Date.now() + 7_200_000))).toBeLessThan(30_000);
    service.clockAhead = 0;
    await admin.button("check");
    expect((await helper("state")).status).toMatchObject({ error: "" });
  });

  test("switched off: says so at once, then stays silent", async () => {
    const from = service.events.length;
    await admin.rest("POST", "/plugins/sitewarden/sitewarden", { status: "inactive" });
    await service.until("the goodbye", (all) =>
      all
        .slice(from)
        .some((x) => x.reason === "plugin deactivated: SiteWarden, so monitoring stopped"),
    );
    const last = service.events.length;
    await new Browser("203.0.113.30").open("/?x=<script>");
    await new Promise((r) => setTimeout(r, 500));
    expect(service.events).toHaveLength(last);
    expect((await helper("state")).cron).toBe(false);
    await admin.rest("POST", "/plugins/sitewarden/sitewarden", { status: "active" });
    expect((await helper("state")).cron).toBe(true);
  });

  test("nothing was ever refused as invalid or badly signed", () => {
    const reasons = new Set(service.refused);
    for (const bad of ["invalid", "bad_signature", "too_large", "replayed"])
      expect([...reasons]).not.toContain(bad);
  });
});
