import { Hono } from "hono";
import { and, gt, isNull, or } from "drizzle-orm";
import { createDb, schema } from "@soc/db";
import { PUBLIC_KEY_RE } from "@soc/shared";
import { fail, type IngestEnv } from "../context.ts";
import { siteForKey } from "../lib/keys.ts";
import { verifySignature } from "../lib/signature.ts";

const CACHE_S = 30;
const cacheUrl = (siteId: string) => `https://ingest-cache.internal/blocklist/${siteId}`;

/**
 * The edge connector's view of the site's lists (SPEC §11 block mode). Signed
 * like /v1/events, over an empty body. Allow entries come too: they win.
 */
export const blocklistRoutes = new Hono<IngestEnv>().get("/", async (c) => {
  const key = c.req.header("x-site-key") ?? "";
  if (!PUBLIC_KEY_RE.test(key)) return fail(c, 401, "unknown_key");
  const site = await siteForKey(c.env, c.executionCtx, key);
  if (!site?.verified) return fail(c, 401, "unknown_key");
  const signed = await verifySignature(
    site.secretKeyHash,
    c.req.header("x-timestamp"),
    c.req.header("x-signature"),
    "",
    Date.now(),
  );
  if (!signed.ok) return fail(c, 401, signed.reason);

  const cache = caches.default;
  const hit = await cache.match(cacheUrl(site.siteId));
  if (hit) return new Response(hit.body, { headers: { "content-type": "application/json" } });
  const now = Date.now();
  const scope = await createDb(c.env).forOrg(site.orgId).forSite(site.siteId);
  const rows = await scope.select(schema.lists, {
    where: and(or(isNull(schema.lists.expiresAt), gt(schema.lists.expiresAt, now))),
    limit: 500,
  });
  const body = JSON.stringify({
    entries: rows.map((r) => ({
      kind: r.kind,
      match: r.match,
      value: r.value,
      expiresAt: r.expiresAt,
    })),
  });
  c.executionCtx.waitUntil(
    cache.put(
      cacheUrl(site.siteId),
      new Response(body, { headers: { "cache-control": `max-age=${CACHE_S}` } }),
    ),
  );
  return new Response(body, { headers: { "content-type": "application/json" } });
});
