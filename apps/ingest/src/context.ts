import type { Context } from "hono";
import type { Env } from "./env.ts";
import type { Geo } from "./lib/points.ts";

export interface IngestEnv {
  Bindings: Env;
}
export type IngestContext = Context<IngestEnv>;

export function clientIp(c: IngestContext): string {
  return c.req.header("cf-connecting-ip") ?? "unknown";
}

/** Free GeoIP from Cloudflare (SPEC §4); empty when running locally. */
export function geoOf(c: IngestContext): Geo {
  const cf = c.req.raw.cf as { country?: unknown; asn?: unknown } | undefined;
  return {
    country: typeof cf?.country === "string" && /^[A-Z]{2}$/.test(cf.country) ? cf.country : "",
    asn: typeof cf?.asn === "number" ? cf.asn : null,
  };
}

export function fail(c: IngestContext, status: 400 | 401 | 403 | 413 | 429, code: string) {
  return c.json({ error: code }, status);
}
