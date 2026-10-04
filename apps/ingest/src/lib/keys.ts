import { createDb, type IngestSite } from "@soc/db";
import type { Env, WaitUntil } from "../env.ts";

const KEY_TTL_S = 60;
const cacheUrl = (publicKey: string) => `https://ingest-cache.internal/key/${publicKey}`;

/**
 * Site for a public key, cached per Cloudflare location for 60 seconds
 * (SPEC §8 step 1). Unknown keys are cached too, so a flood of bad keys
 * cannot reach D1.
 */
export async function siteForKey(
  env: Env,
  ctx: WaitUntil,
  publicKey: string,
): Promise<IngestSite | null> {
  const cache = caches.default;
  const hit = await cache.match(cacheUrl(publicKey));
  if (hit) return (await hit.json()) as IngestSite | null;
  const site = await createDb(env).ingest.siteByPublicKey(publicKey);
  ctx.waitUntil(
    cache.put(
      cacheUrl(publicKey),
      Response.json(site, { headers: { "cache-control": `max-age=${KEY_TTL_S}` } }),
    ),
  );
  return site;
}
