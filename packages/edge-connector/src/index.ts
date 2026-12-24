/**
 * Edge connector (SPEC §6 Method 3). Runs on the customer's own free
 * Cloudflare account in front of their site. Every request goes to the origin
 * untouched; metadata is recorded after the response and never on the
 * critical path. If anything here fails, the visitor still gets the page.
 */
import { VERIFY_PATH, type ServerEvent } from "@soc/shared";
import { shouldBlock } from "./blocklist.ts";
import type { EventBuffer } from "./buffer.ts";
import { geo, loginPaths, requestEvent, type CfInfo } from "./events.ts";
import { enqueue } from "./local.ts";
import { BEACON_PATH, STATUS_PATH } from "./paths.ts";
import { siteOf } from "./send.ts";
import { status } from "./status.ts";

// Cloudflare refuses a Worker whose main file exports anything but handlers.
export { EventBuffer } from "./buffer.ts";

export interface Env {
  /** The connection code from the site's Connect page. A secret: it holds the site's key. */
  SITEWARDEN_CODE?: string;
  LOGIN_PATHS?: string;
  FLUSH_MINUTES?: string;
  /** "on" refuses requests from blocked sources with a 403 (allow entries win). */
  BLOCK_MODE?: string;
  /** Missing when the connector was pasted into Cloudflare's editor: it then sends by itself. */
  BUFFER?: DurableObjectNamespace<EventBuffer>;
}

const BEACON_MAX_BYTES = 2048;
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

async function blocked(request: Request, env: Env, ctx: ExecutionContext): Promise<boolean> {
  try {
    const site = siteOf(env);
    if (!site) return false;
    const cf = request.cf as CfInfo | undefined;
    return await shouldBlock(site, ctx, {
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
    const site = siteOf(env);
    if (url.pathname === STATUS_PATH && (!site || url.searchParams.get("key") === site.siteKey))
      return status(env);
    // Being able to put this Worker in front of a website proves who runs it.
    if (url.pathname === VERIFY_PATH && site?.verifyToken)
      return new Response(site.verifyToken, {
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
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
