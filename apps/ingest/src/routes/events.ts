import { Hono } from "hono";
import type { EventSource } from "@soc/detections";
import { signatureHits } from "@soc/detections";
import {
  eventBatchSchema,
  INGEST_LIMITS,
  isOwnScan,
  isVisitorAddress,
  PUBLIC_KEY_RE,
  type ServerEvent,
} from "@soc/shared";
import { fail, type IngestEnv } from "../context.ts";
import { parseJson, readCapped } from "../lib/body.ts";
import { ingestConfig } from "../config.ts";
import { MAX_VERIFICATIONS_PER_INVOCATION, settleBotClass } from "../lib/crawlers.ts";
import { signedLimit } from "../lib/limits.ts";
import { classifyEvent, eventFields, isPageLoad } from "../lib/points.ts";
import {
  enrichGeo,
  needsGeo,
  MAX_GEO_LOOKUPS_PER_INVOCATION,
  type GeoCheck,
} from "../lib/geoip.ts";
import { dailySalt, visitorHash } from "../lib/salt.ts";
import { authenticate } from "../lib/authenticate.ts";
import { writeTraffic } from "../lib/write.ts";
import { eventTime, toDetectionEvent } from "../monitor/events.ts";
import type { MonitorItem } from "../monitor/site-monitor.ts";

const REPLAY_TTL_S = INGEST_LIMITS.hmacMaxSkewMs / 1000;
const replayUrl = (sig: string) => `https://ingest-cache.internal/replay/${sig}`;

/** Connectors name themselves; anything else is one of the SDKs. */
const SOURCES: Readonly<Record<string, EventSource>> = {
  edge: "edge",
  wordpress: "wordpress",
  logs: "logs",
};

/**
 * Request text judged inside this Worker's 10 ms of CPU: several times an
 * ordinary batch. Batches stuffed with very long addresses go over, and the
 * rest is judged in the site's Durable Object, which has 30 seconds, so an
 * attacker can't use up the time and have a whole batch dropped (ADR 0014).
 */
export const INLINE_CHARS = 32_000;

/**
 * Signed server events from SDKs, plugins and the edge connector (SPEC §6,
 * §8): counted in Analytics Engine, then judged by the site's monitor.
 */
export const eventRoutes = new Hono<IngestEnv>().post("/", async (c) => {
  const config = ingestConfig(c.env);
  const key = c.req.header("x-site-key") ?? "";
  if (!PUBLIC_KEY_RE.test(key)) return fail(c, 401, "unknown_key");
  const raw = await readCapped(c.req.raw, INGEST_LIMITS.eventsMaxBytes);
  if (raw === null) return fail(c, 413, "too_large");

  const now = Date.now();
  const auth = await authenticate(c, key, raw, now);
  if (!auth.ok) return auth.res;
  const { site, signature, sentAt } = auth;
  // Only this site's own signed calls count towards its limit.
  const retry = await signedLimit(c.env, "events", key);
  if (retry) return c.json({ error: "rate_limited" }, 429, { "retry-after": String(retry) });

  // Best-effort replay guard, per Cloudflare location (ADR 0008).
  const cache = caches.default;
  if (await cache.match(replayUrl(signature))) return fail(c, 401, "replayed");
  await cache.put(
    replayUrl(signature),
    new Response("1", { headers: { "cache-control": `max-age=${REPLAY_TTL_S}` } }),
  );

  const parsed = eventBatchSchema.safeParse(parseJson(raw));
  if (!parsed.success) return fail(c, 400, "invalid");
  const source = SOURCES[c.req.header("x-source") ?? ""] ?? "sdk";
  const check = {
    dohUrl: config.dohUrl,
    ctx: c.executionCtx,
    budget: { left: MAX_VERIFICATIONS_PER_INVOCATION },
  };
  // Country and ASN for login events whose connector couldn't supply them.
  const geoCheck: GeoCheck = {
    dohUrl: config.dohUrl,
    ctx: c.executionCtx,
    budget: { left: MAX_GEO_LOOKUPS_PER_INVOCATION },
    seen: new Map(),
  };
  /** Views from the snippet and pages served: both count visitors, without knowing who they are. */
  const isVisit = (e: ServerEvent) => e.type === "pageview" || isPageLoad(e);
  const salt = parsed.data.events.some(isVisit) ? await dailySalt(c.env, c.executionCtx) : "";
  /** One visitor's pages arrive together: worked out once, to spare the CPU budget. */
  const visitors = new Map<string, Promise<string>>();
  const visitorOf = (ip: string, ua: string) => {
    const key = `${ip} ${ua}`;
    const known = visitors.get(key) ?? visitorHash(salt, site.siteId, ip, ua);
    visitors.set(key, known);
    return known;
  };
  const items: MonitorItem[] = [];
  let chars = 0;
  for (const e of parsed.data.events) {
    const ua = e.ua ?? "";
    const bot = await settleBotClass(classifyEvent(e), ua, e.ip, check);
    if (needsGeo(e) && isVisitorAddress(e.ip)) await enrichGeo(e, geoCheck);
    const visitor = isVisit(e) && isVisitorAddress(e.ip) ? await visitorOf(e.ip, ua) : "";
    const fields = eventFields(site.domainAscii, e, source, { bot, visitorHash: visitor });
    // Page views relayed from the snippet are client-reported: counted, never
    // detected on. Neither is our own weekly scan looking for exposed files.
    if (
      e.type !== "pageview" &&
      !(await isOwnScan(config.encryptionKey, site.siteId, e.query, now))
    ) {
      const de = toDetectionEvent(e, source, bot, eventTime(e.ts, sentAt, now));
      chars += (de.path?.length ?? 0) + (de.query?.length ?? 0);
      // Login and admin events wait for the monitor, which knows Tor's exits.
      const hits = e.type === "request" && chars <= INLINE_CHARS ? signatureHits(de) : undefined;
      fields.rules = hits?.map((h) => h.ruleId).join(",") ?? "";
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
