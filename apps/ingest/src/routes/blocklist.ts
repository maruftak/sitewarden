import { Hono } from "hono";
import { and, gt, isNull, or } from "drizzle-orm";
import { createDb, schema } from "@soc/db";
import { PUBLIC_KEY_RE } from "@soc/shared";
import { fail, type IngestEnv } from "../context.ts";
import { signedLimit } from "../lib/limits.ts";
import { authenticate } from "../lib/authenticate.ts";

const CACHE_S = 30;
const cacheUrl = (siteId: string) => `https://ingest-cache.internal/blocklist/${siteId}`;

/**
 * The edge connector's view of the site's lists (SPEC §11 block mode). Signed
 * like /v1/events, over an empty body. Allow entries come too: they win.
 */
export const blocklistRoutes = new Hono<IngestEnv>().get("/", async (c) => {
  const key = c.req.header("x-site-key") ?? "";
  if (!PUBLIC_KEY_RE.test(key)) return fail(c, 401, "unknown_key");
  const auth = await authenticate(c, key, "", Date.now());
  if (!auth.ok) return auth.res;
  const { site } = auth;
  const retry = await signedLimit(c.env, "lists", key);
  if (retry) return c.json({ error: "rate_limited" }, 429, { "retry-after": String(retry) });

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
