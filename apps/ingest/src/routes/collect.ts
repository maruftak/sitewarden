import { Hono } from "hono";
import { collectSchema, INGEST_LIMITS } from "@soc/shared";
import {
  clientIp,
  clientNetwork,
  fail,
  geoOf,
  type IngestContext,
  type IngestEnv,
} from "../context.ts";
import { parseJson, readCapped } from "../lib/body.ts";
import { siteForKey } from "../lib/keys.ts";
import { ingestConfig } from "../config.ts";
import { MAX_VERIFICATIONS_PER_INVOCATION, settleBotClass } from "../lib/crawlers.ts";
import { beaconLimit } from "../lib/limits.ts";
import { classifySnippet, collectFields } from "../lib/points.ts";
import { dailySalt, visitorHash } from "../lib/salt.ts";
import { writeTraffic } from "../lib/write.ts";

/** Host of the page that sent the beacon: Origin, else Referer. */
function pageHost(c: IngestContext): string | null {
  for (const h of [c.req.header("origin"), c.req.header("referer")]) {
    if (!h || h === "null") continue;
    try {
      return new URL(h).hostname.toLowerCase();
    } catch {
      continue;
    }
  }
  return null;
}

function cors(origin: string | undefined): Record<string, string> {
  return origin ? { "access-control-allow-origin": origin, vary: "Origin" } : { vary: "Origin" };
}

/**
 * Browser snippet beacons (SPEC §6 Method 1, §8). The public key is not
 * secret, so the page's Origin must match the site's verified domain, and the
 * data is labelled client-reported (source "snippet").
 */
export const collectRoutes = new Hono<IngestEnv>()
  .options("/", (c) =>
    c.body(null, 204, {
      ...cors(c.req.header("origin")),
      "access-control-allow-methods": "POST",
      "access-control-allow-headers": "content-type",
      "access-control-max-age": "86400",
    }),
  )
  .post("/", async (c) => {
    const config = ingestConfig(c.env);
    const raw = await readCapped(c.req.raw, INGEST_LIMITS.collectMaxBytes);
    if (raw === null) return fail(c, 413, "too_large");
    const parsed = collectSchema.safeParse(parseJson(raw));
    if (!parsed.success) return fail(c, 400, "invalid");
    const payload = parsed.data;

    const ip = clientIp(c);
    const retry = await beaconLimit(c.env, clientNetwork(c), payload.k);
    if (retry) return c.json({ error: "rate_limited" }, 429, { "retry-after": String(retry) });

    const site = await siteForKey(c.env, c.executionCtx, payload.k);
    if (!site?.verified) return fail(c, 401, "unknown_key");
    const host = pageHost(c);
    if (host !== site.domainAscii && host !== `www.${site.domainAscii}`)
      return fail(c, 403, "origin_mismatch");

    const ua = c.req.header("user-agent") ?? "";
    const geo = geoOf(c);
    const bot = await settleBotClass(classifySnippet(payload, ua, geo), ua, ip, {
      dohUrl: config.dohUrl,
      ctx: c.executionCtx,
      budget: { left: MAX_VERIFICATIONS_PER_INVOCATION },
    });
    const salt = await dailySalt(c.env, c.executionCtx);
    const fields = collectFields(site.domainAscii, payload, {
      userAgent: ua,
      geo,
      bot,
      visitorHash: await visitorHash(salt, site.siteId, ip, ua),
    });
    await writeTraffic(c.env, config, site.siteId, fields);
    return c.body(null, 202, cors(c.req.header("origin")));
  });
