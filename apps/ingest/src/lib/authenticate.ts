import type { IngestSite } from "@soc/db";
import { clientNetwork, fail, type IngestContext } from "../context.ts";
import { siteForKey } from "./keys.ts";
import { rejectedLimit } from "./limits.ts";
import { verifySignature } from "./signature.ts";

export type Authenticated =
  { ok: true; site: IngestSite; signature: string; sentAt: number } | { ok: false; res: Response };

/**
 * Proves a server call comes from the site its key names. Refused calls are
 * limited per address; accepted ones never are: every customer's edge
 * connector reaches us from the same Cloudflare address, and so do all the
 * sites on one shared host (ADR 0014).
 */
export async function authenticate(
  c: IngestContext,
  key: string,
  body: string,
  now: number,
): Promise<Authenticated> {
  const refuse = async (reason: string): Promise<Authenticated> => {
    const retry = await rejectedLimit(c.env, clientNetwork(c));
    return {
      ok: false,
      res: retry
        ? c.json({ error: "rate_limited" }, 429, { "retry-after": String(retry) })
        : fail(c, 401, reason),
    };
  };
  const site = await siteForKey(c.env, c.executionCtx, key);
  if (!site?.verified) return refuse("unknown_key");
  const timestamp = c.req.header("x-timestamp");
  const signature = c.req.header("x-signature");
  const signed = await verifySignature(site.secretKeyHash, timestamp, signature, body, now);
  if (!signed.ok) return refuse(signed.reason);
  return { ok: true, site, signature: signature ?? "", sentAt: Number(timestamp) };
}
