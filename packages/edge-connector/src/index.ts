/**
 * Edge connector (SPEC §6 Method 3). Runs on the customer's own free
 * Cloudflare account in front of their site. Every request goes to the origin
 * untouched; metadata is recorded after the response and never on the
 * critical path. If anything here fails, the visitor still gets the page.
 */
import type { ServerEvent } from "@soc/shared";
import { shouldBlock } from "./blocklist.ts";
import type { EventBuffer } from "./buffer.ts";
import { geo, requestEvent, type CfInfo } from "./events.ts";

export { EventBuffer } from "./buffer.ts";

export interface Env {
  INGEST_URL: string;
  SITE_KEY: string;
  SECRET_KEY: string;
  LOGIN_PATHS?: string;
  FLUSH_MINUTES?: string;
  /** "on" refuses requests from blocked sources with a 403 (allow entries win). */
  BLOCK_MODE?: string;
  BUFFER: DurableObjectNamespace<EventBuffer>;
}

/** The snippet posts here on connected sites, so beacons cost the platform nothing (ADR 0004 §3). */
export const BEACON_PATH = "/_soc/collect";
const BEACON_MAX_BYTES = 2048;
/** Per-isolate micro-batch: one Durable Object call per 25 requests or 10 seconds. */
const LOCAL_MAX = 25;
const LOCAL_MAX_AGE_MS = 10_000;

let local: ServerEvent[] = [];
let localSince = 0;

function buffer(env: Env) {
  return env.BUFFER.get(env.BUFFER.idFromName("buffer"));
}

function enqueue(env: Env, ctx: ExecutionContext, event: ServerEvent, now = Date.now()): void {
  if (!local.length) localSince = now;
  local.push(event);
  if (local.length >= LOCAL_MAX || now - localSince >= LOCAL_MAX_AGE_MS) {
    const batch = local;
    local = [];
    ctx.waitUntil(
      buffer(env)
        .add(batch)
        .catch(() => undefined),
    );
  }
}

/** Test hook: forget the per-isolate batch. */
export function resetLocal(): void {
  local = [];
  localSince = 0;
}

async function beacon(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  if (request.method !== "POST")
    return new Response(null, { status: 405, headers: { allow: "POST" } });
  const text = await request.text();
  if (text.length > BEACON_MAX_BYTES) return new Response(null, { status: 413 });
  let p: Record<string, unknown>;
  try {
    p = JSON.parse(text) as Record<string, unknown>;
  } catch {
    return new Response(null, { status: 400 });
  }
  const str = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : undefined);
  const num = (v: unknown) =>
    typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 20_000 ? v : undefined;
  const path = str(p.p, 2048) ?? "/";
  const event: ServerEvent = {
    type: "pageview",
    ts: Date.now(),
    ip: request.headers.get("cf-connecting-ip") ?? "unknown",
    path: path.split(/[?#]/)[0] || "/",
    ua: str(request.headers.get("user-agent"), 512),
    referrer: str(p.r, 512),
    screenWidth: num(p.sw),
    screenHeight: num(p.sh),
    webdriver: p.wd === true,
    ...geo(request.cf as CfInfo | undefined),
  };
  enqueue(env, ctx, event);
  return new Response(null, { status: 202 });
}

function blocked(request: Request, env: Env, ctx: ExecutionContext): boolean {
  try {
    const cf = request.cf as CfInfo | undefined;
    return shouldBlock(
      { ingestUrl: env.INGEST_URL, siteKey: env.SITE_KEY, secretKey: env.SECRET_KEY },
      ctx,
      {
        ip: request.headers.get("cf-connecting-ip") ?? undefined,
        asn: typeof cf?.asn === "number" ? cf.asn : undefined,
        country: typeof cf?.country === "string" ? cf.country : undefined,
        ua: request.headers.get("user-agent") ?? undefined,
      },
    );
  } catch {
    return false;
  }
}

export default {
  async fetch(request, env, ctx): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === BEACON_PATH) {
      try {
        return await beacon(request, env, ctx);
      } catch {
        return new Response(null, { status: 202 });
      }
    }
    const start = Date.now();
    if (env.BLOCK_MODE === "on" && blocked(request, env, ctx)) {
      const refused = new Response("Access denied.", {
        status: 403,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
      try {
        enqueue(env, ctx, requestEvent(request, refused, start));
      } catch {
        // Monitoring must never break the site.
      }
      return refused;
    }
    const response = await fetch(request);
    try {
      enqueue(env, ctx, requestEvent(request, response, start));
    } catch {
      // Monitoring must never break the site.
    }
    return response;
  },
} satisfies ExportedHandler<Env>;
