import { Hono } from "hono";
import { eventBatchSchema, INGEST_LIMITS, PUBLIC_KEY_RE } from "@soc/shared";
import { clientIp, fail, type IngestEnv } from "../context.ts";
import { parseJson, readCapped } from "../lib/body.ts";
import { siteForKey } from "../lib/keys.ts";
import { checkIngestLimits } from "../lib/limits.ts";
import { eventPoint } from "../lib/points.ts";
import { verifySignature } from "../lib/signature.ts";

const REPLAY_TTL_S = INGEST_LIMITS.hmacMaxSkewMs / 1000;
const replayUrl = (sig: string) => `https://ingest-cache.internal/replay/${sig}`;

/**
 * Signed server events from SDKs and plugins (SPEC §6 Method 4, §8).
 * Auth and admin events are counted in Analytics Engine for now; storing them
 * as security events arrives with the detection engine (M3).
 */
export const eventRoutes = new Hono<IngestEnv>().post("/", async (c) => {
  const key = c.req.header("x-site-key") ?? "";
  if (!PUBLIC_KEY_RE.test(key)) return fail(c, 401, "unknown_key");
  const raw = await readCapped(c.req.raw, INGEST_LIMITS.eventsMaxBytes);
  if (raw === null) return fail(c, 413, "too_large");

  const retry = await checkIngestLimits(c.env, clientIp(c), key);
  if (retry) return c.json({ error: "rate_limited" }, 429, { "retry-after": String(retry) });

  const site = await siteForKey(c.env, c.executionCtx, key);
  if (!site?.verified) return fail(c, 401, "unknown_key");

  const signature = c.req.header("x-signature");
  const check = await verifySignature(
    site.secretKeyHash,
    c.req.header("x-timestamp"),
    signature,
    raw,
    Date.now(),
  );
  if (!check.ok) return fail(c, 401, check.reason);

  // Best-effort replay guard, per Cloudflare location (ADR 0008).
  const cache = caches.default;
  if (await cache.match(replayUrl(signature ?? ""))) return fail(c, 401, "replayed");
  await cache.put(
    replayUrl(signature ?? ""),
    new Response("1", { headers: { "cache-control": `max-age=${REPLAY_TTL_S}` } }),
  );

  const parsed = eventBatchSchema.safeParse(parseJson(raw));
  if (!parsed.success) return fail(c, 400, "invalid");
  for (const e of parsed.data.events)
    c.env.TRAFFIC.writeDataPoint(eventPoint(site.siteId, e, "sdk"));
  return c.json({ accepted: parsed.data.events.length }, 202);
});
