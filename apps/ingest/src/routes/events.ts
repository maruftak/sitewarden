import { Hono } from "hono";
import { eventBatchSchema, INGEST_LIMITS, PUBLIC_KEY_RE } from "@soc/shared";
import { clientIp, fail, type IngestEnv } from "../context.ts";
import { parseJson, readCapped } from "../lib/body.ts";
import { siteForKey } from "../lib/keys.ts";
import { signatureHits } from "@soc/detections";
import { ingestConfig } from "../config.ts";
import { MAX_VERIFICATIONS_PER_INVOCATION, settleBotClass } from "../lib/crawlers.ts";
import { checkIngestLimits } from "../lib/limits.ts";
import { classifyEvent, eventFields } from "../lib/points.ts";
import { dailySalt, visitorHash } from "../lib/salt.ts";
import { verifySignature } from "../lib/signature.ts";
import { writeTraffic } from "../lib/write.ts";
import { toDetectionEvent } from "../monitor/events.ts";
import type { MonitorItem } from "../monitor/site-monitor.ts";

const REPLAY_TTL_S = INGEST_LIMITS.hmacMaxSkewMs / 1000;
const replayUrl = (sig: string) => `https://ingest-cache.internal/replay/${sig}`;

/**
 * Signed server events from SDKs and plugins (SPEC §6 Method 4, §8).
 * Auth and admin events are counted in Analytics Engine for now; storing them
 * as security events arrives with the detection engine (M3).
 */
export const eventRoutes = new Hono<IngestEnv>().post("/", async (c) => {
  const config = ingestConfig(c.env);
  const key = c.req.header("x-site-key") ?? "";
  if (!PUBLIC_KEY_RE.test(key)) return fail(c, 401, "unknown_key");
  const raw = await readCapped(c.req.raw, INGEST_LIMITS.eventsMaxBytes);
  if (raw === null) return fail(c, 413, "too_large");

  const retry = await checkIngestLimits(c.env, clientIp(c), key);
  if (retry) return c.json({ error: "rate_limited" }, 429, { "retry-after": String(retry) });

  const site = await siteForKey(c.env, c.executionCtx, key);
  if (!site?.verified) return fail(c, 401, "unknown_key");

  const signature = c.req.header("x-signature");
  const signed = await verifySignature(
    site.secretKeyHash,
    c.req.header("x-timestamp"),
    signature,
    raw,
    Date.now(),
  );
  if (!signed.ok) return fail(c, 401, signed.reason);

  // Best-effort replay guard, per Cloudflare location (ADR 0008).
  const cache = caches.default;
  if (await cache.match(replayUrl(signature ?? ""))) return fail(c, 401, "replayed");
  await cache.put(
    replayUrl(signature ?? ""),
    new Response("1", { headers: { "cache-control": `max-age=${REPLAY_TTL_S}` } }),
  );

  const parsed = eventBatchSchema.safeParse(parseJson(raw));
  if (!parsed.success) return fail(c, 400, "invalid");
  // The edge connector identifies itself; everything else is an SDK or plugin.
  const source = c.req.header("x-source") === "edge" ? "edge" : "sdk";
  const check = {
    dohUrl: config.dohUrl,
    ctx: c.executionCtx,
    budget: { left: MAX_VERIFICATIONS_PER_INVOCATION },
  };
  const salt = parsed.data.events.some((e) => e.type === "pageview")
    ? await dailySalt(c.env, c.executionCtx)
    : "";
  const now = Date.now();
  const items: MonitorItem[] = [];
  for (const e of parsed.data.events) {
    const ua = e.ua ?? "";
    const bot = await settleBotClass(classifyEvent(e), ua, e.ip, check);
    const visitor = e.type === "pageview" ? await visitorHash(salt, site.siteId, e.ip, ua) : "";
    const fields = eventFields(site.domainAscii, e, source, { bot, visitorHash: visitor });
    // Page views relayed from the snippet are client-reported: counted, never detected on.
    if (e.type !== "pageview") {
      const de = toDetectionEvent(e, source, bot, now);
      const hits = signatureHits(de);
      fields.rules = hits.map((h) => h.ruleId).join(",");
      items.push({ e: de, hits });
    }
    await writeTraffic(c.env, config, site.siteId, fields);
  }
  // Stateful rules, incidents and storage happen in the site's Durable Object,
  // once per batch, after the response.
  if (items.length) {
    const monitor = c.env.SITE_MONITOR.get(c.env.SITE_MONITOR.idFromName(site.siteId));
    c.executionCtx.waitUntil(
      monitor.ingest({ orgId: site.orgId, siteId: site.siteId, items }).catch((err: unknown) => {
        console.error("monitor ingest failed", err instanceof Error ? err.name : "unknown");
      }),
    );
  }
  return c.json({ accepted: parsed.data.events.length }, 202);
});
