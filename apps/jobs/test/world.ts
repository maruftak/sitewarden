/**
 * The outside world for jobs tests: DNS-over-HTTPS, websites, the mail sink,
 * Telegram and Cloudflare's APIs, all answered from tables the test fills.
 */
import { env } from "cloudflare:test";
import { vi } from "vitest";
import { createDb, schema } from "@soc/db";
import { channelAad, seal } from "@soc/notify";
import { newId } from "@soc/shared";
import { SITES_KEY } from "../src/jobs/uptime.ts";

export interface Mail {
  to: string;
  subject: string;
  text: string;
}

type Handler = (req: Request) => Response | Promise<Response>;

export const world = {
  mail: [] as Mail[],
  telegram: [] as { chat_id: string; text: string }[],
  dns: {} as Record<string, { A?: string[]; AAAA?: string[]; TXT?: string[] }>,
  http: {} as Record<string, Handler>,
  calls: [] as string[],
};

const TYPES: Record<string, number> = { A: 1, AAAA: 28, TXT: 16 };

export function installWorld(): void {
  world.mail = [];
  world.telegram = [];
  world.dns = {};
  world.http = {};
  world.calls = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const req = new Request(input, init);
    const url = new URL(req.url);
    world.calls.push(url.href);
    if (url.href === "https://mail.test/mail") {
      world.mail.push((await req.json()) as Mail);
      return new Response(null, { status: 202 });
    }
    if (url.href === "https://api.telegram.org/bot123:test/sendMessage") {
      world.telegram.push((await req.json()) as { chat_id: string; text: string });
      return Response.json({ ok: true });
    }
    if (url.hostname === "cloudflare-dns.com") {
      const name = url.searchParams.get("name") ?? "";
      const type = url.searchParams.get("type") ?? "A";
      const zone = world.dns[name];
      if (!zone) return Response.json({ Status: 3 });
      const answers = (zone as Record<string, string[] | undefined>)[type] ?? [];
      return Response.json({
        Status: 0,
        Answer: answers.map((data) => ({
          name,
          type: TYPES[type],
          data: type === "TXT" ? `"${data}"` : data,
        })),
      });
    }
    const handler = world.http[url.href] ?? world.http[`${url.origin}${url.pathname}`];
    if (handler) return handler(req);
    throw new TypeError(`world: no route for ${url.href}`);
  });
}

/** A public address for a domain. */
export function publicHost(domain: string): void {
  world.dns[domain] = { A: ["93.184.216.34"] };
}

export interface TestSite {
  orgId: string;
  siteId: string;
  domain: string;
  ownerId: string;
}

let counter = 0;

/** A workspace with an owner (who has an email) and one verified site. */
export async function makeSite(name = "Shop"): Promise<TestSite> {
  counter += 1;
  const db = createDb(env);
  const ownerId = newId();
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO users (id, name, email, email_verified, created_at, updated_at) VALUES (?, '', ?, 1, ?, ?)",
  )
    .bind(ownerId, `owner${counter}@shop.example`, now, now)
    .run();
  const orgId = await db.organizations.create(name, ownerId);
  const siteId = newId();
  const domain = `site${counter}-${siteId.slice(-6)}.example.com`;
  await db.forOrg(orgId).insert(schema.sites, {
    id: siteId,
    domainAscii: domain,
    domainDisplay: domain,
    publicKey: `pk_live_${siteId.replace(/-/g, "").slice(0, 24)}`,
    secretKeyHash: "0".repeat(64),
    verifyToken: "t",
    verifiedAt: now,
  });
  return { orgId, siteId, domain, ownerId };
}

/** Puts exactly these sites in the uptime list the minute jobs read. */
export async function useSites(...sites: TestSite[]): Promise<void> {
  await env.INTEL.put(
    SITES_KEY,
    JSON.stringify(
      sites.map((s) => ({
        orgId: s.orgId,
        siteId: s.siteId,
        domainAscii: s.domain,
        timezone: "UTC",
      })),
    ),
  );
}

/** A verified email channel on the workspace. */
export async function emailChannel(
  orgId: string,
  to = "alerts@shop.example",
  over: Partial<typeof schema.notificationChannels.$inferInsert> = {},
): Promise<string> {
  const id = newId();
  await createDb(env)
    .forOrg(orgId)
    .insert(schema.notificationChannels, {
      id,
      type: "email",
      configEncrypted: await seal(
        env.ENCRYPTION_KEY,
        channelAad(orgId, id),
        JSON.stringify({ to }),
      ),
      verifiedAt: Date.now(),
      minSeverity: "high",
      ...over,
    });
  return id;
}

export async function rows<T>(query: string, ...params: unknown[]): Promise<T[]> {
  return (
    await env.DB.prepare(query)
      .bind(...params)
      .all<T>()
  ).results;
}
