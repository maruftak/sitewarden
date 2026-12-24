/**
 * Edge connector (SPEC §6 Method 3). Runs on the customer's own free
 * Cloudflare account in front of their site. Every request goes to the origin
 * untouched; metadata is recorded after the response and never on the
 * critical path. If anything here fails, the visitor still gets the page.
 */
import type { ServerEvent } from "@soc/shared";
import { shouldBlock } from "./blocklist.ts";
import type { EventBuffer } from "./buffer.ts";
import { geo, loginPaths, requestEvent, type CfInfo } from "./events.ts";
import { enqueue } from "./local.ts";
import { checkConnection, sendConfig } from "./send.ts";

export { EventBuffer } from "./buffer.ts";

export const VERSION = "1.0.0";

export interface Env {
  INGEST_URL: string;
  SITE_KEY: string;
  SECRET_KEY: string;
  LOGIN_PATHS?: string;
  FLUSH_MINUTES?: string;
  /** "on" refuses requests from blocked sources with a 403 (allow entries win). */
  BLOCK_MODE?: string;
  /** Missing when the connector was pasted into Cloudflare's editor: it then sends by itself. */
  BUFFER?: DurableObjectNamespace<EventBuffer>;
}

/** The snippet posts here on connected sites, so beacons cost the platform nothing (ADR 0004 §3). */
export const BEACON_PATH = "/_sitewarden/collect";
/** "Is it working?", for whoever set it up: answers only with the site's public key. */
export const STATUS_PATH = "/_sitewarden/status";
const BEACON_MAX_BYTES = 2048;
const STATUS_CACHE_MS = 15_000;
let lastStatus = { at: 0, result: "" };

/** Test hook: forget the last status check. */
export function resetStatus(): void {
  lastStatus = { at: 0, result: "" };
}

async function beacon(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  if (request.method !== "POST")
    return new Response(null, { status: 405, headers: { allow: "POST" } });
  if (Number(request.headers.get("content-length") ?? 0) > BEACON_MAX_BYTES)
    return new Response(null, { status: 413 });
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

async function status(env: Env): Promise<Response> {
  if (Date.now() - lastStatus.at > STATUS_CACHE_MS)
    lastStatus = { at: Date.now(), result: await checkConnection(sendConfig(env)) };
  return Response.json(
    {
      connector: "sitewarden-cloudflare",
      version: VERSION,
      connection: lastStatus.result,
      buffered: Boolean(env.BUFFER),
      blocking: env.BLOCK_MODE === "on",
    },
    { headers: { "cache-control": "no-store", "x-robots-tag": "noindex" } },
  );
}

async function blocked(request: Request, env: Env, ctx: ExecutionContext): Promise<boolean> {
  try {
    const cf = request.cf as CfInfo | undefined;
    return await shouldBlock(sendConfig(env), ctx, {
      ip: request.headers.get("cf-connecting-ip") ?? undefined,
      asn: typeof cf?.asn === "number" ? cf.asn : undefined,
      country: typeof cf?.country === "string" ? cf.country : undefined,
      ua: request.headers.get("user-agent") ?? undefined,
    });
  } catch {
    return false;
  }
}

/** Notes a finished request. Monitoring must never break the site. */
function record(request: Request, response: Response, env: Env, ctx: ExecutionContext, t: number) {
  try {
    const event = requestEvent(request, response, t, Date.now(), loginPaths(env.LOGIN_PATHS));
    enqueue(env, ctx, event);
  } catch {
    // The visitor already has their page.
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
    if (url.pathname === STATUS_PATH && url.searchParams.get("key") === sendConfig(env).siteKey)
      return status(env);
    const start = Date.now();
    if (env.BLOCK_MODE === "on" && (await blocked(request, env, ctx))) {
      const refused = new Response("Access denied.", {
        status: 403,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
      record(request, refused, env, ctx, start);
      return refused;
    }
    const response = await fetch(request);
    record(request, response, env, ctx, start);
    return response;
  },
} satisfies ExportedHandler<Env>;
