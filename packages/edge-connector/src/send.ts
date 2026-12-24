import type { ServerEvent } from "@soc/shared";

const enc = new TextEncoder();
const hex = (b: ArrayBuffer) =>
  Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");

async function hmac(key: string, msg: string): Promise<string> {
  const k = await crypto.subtle.importKey(
    "raw",
    enc.encode(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
}

export interface SendConfig {
  ingestUrl: string;
  siteKey: string;
  secretKey: string;
}

export const sendConfig = (env: {
  INGEST_URL: string;
  SITE_KEY: string;
  SECRET_KEY: string;
}): SendConfig => ({
  // Pasted values often bring a space or a line break along.
  ingestUrl: (env.INGEST_URL ?? "").trim().replace(/\/v1\/.*$/, ""),
  siteKey: (env.SITE_KEY ?? "").trim(),
  secretKey: (env.SECRET_KEY ?? "").trim(),
});

export const MAX_BATCH = 100;
/** Complaints about a wrong key go to the Worker's own log, not once per batch. */
const COMPLAIN_EVERY_MS = 60_000;
let complainedAt = 0;

/** Headers that prove a request comes from this site (SPEC §6, ADR 0008). */
export async function signedHeaders(
  cfg: SendConfig,
  body: string,
  now = Date.now(),
): Promise<Record<string, string>> {
  const key = hex(await crypto.subtle.digest("SHA-256", enc.encode(cfg.secretKey)));
  const timestamp = String(now);
  return {
    "x-source": "edge",
    "x-site-key": cfg.siteKey,
    "x-timestamp": timestamp,
    "x-signature": await hmac(key, `${timestamp}.${body}`),
  };
}

export const ingestBase = (cfg: SendConfig) => cfg.ingestUrl.replace(/\/+$/, "");

/**
 * Posts events signed, 100 per request (signing key = SHA-256 of the secret).
 * Returns the events that could not be delivered.
 */
export async function sendEvents(cfg: SendConfig, events: ServerEvent[]): Promise<ServerEvent[]> {
  const failed: ServerEvent[] = [];
  for (let i = 0; i < events.length; i += MAX_BATCH) {
    const batch = events.slice(i, i + MAX_BATCH);
    const body = JSON.stringify({ events: batch });
    try {
      const res = await fetch(`${ingestBase(cfg)}/v1/events`, {
        method: "POST",
        headers: { "content-type": "application/json", ...(await signedHeaders(cfg, body)) },
        body,
        signal: AbortSignal.timeout(10_000),
      });
      // 4xx means our configuration is wrong; resending won't fix it.
      if (res.status >= 500 || res.status === 429) failed.push(...batch);
      else if (!res.ok && Date.now() - complainedAt > COMPLAIN_EVERY_MS) {
        complainedAt = Date.now();
        console.warn(
          `SiteWarden refused this site's events (${res.status}). Check SITE_KEY and SECRET_KEY, and that the site is still verified.`,
        );
      }
    } catch {
      failed.push(...batch);
    }
  }
  return failed;
}

/** One signed call that changes nothing: do the address and keys work? */
export async function checkConnection(cfg: SendConfig): Promise<string> {
  if (!cfg.secretKey) return "missing_secret_key";
  try {
    const res = await fetch(`${ingestBase(cfg)}/v1/blocklist`, {
      headers: await signedHeaders(cfg, ""),
      signal: AbortSignal.timeout(5_000),
    });
    if (res.ok) return "ok";
    const body = (await res.json().catch(() => null)) as { error?: unknown } | null;
    return typeof body?.error === "string" ? body.error.slice(0, 40) : `status_${res.status}`;
  } catch {
    return "unreachable";
  }
}
