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

export const MAX_BATCH = 100;

/**
 * Posts events signed, 100 per request (SPEC §6: signing key = SHA-256 of the
 * secret, ADR 0008). Returns the events that could not be delivered.
 */
export async function sendEvents(cfg: SendConfig, events: ServerEvent[]): Promise<ServerEvent[]> {
  const key = hex(await crypto.subtle.digest("SHA-256", enc.encode(cfg.secretKey)));
  const failed: ServerEvent[] = [];
  for (let i = 0; i < events.length; i += MAX_BATCH) {
    const batch = events.slice(i, i + MAX_BATCH);
    const body = JSON.stringify({ events: batch });
    const timestamp = String(Date.now());
    try {
      const res = await fetch(`${cfg.ingestUrl.replace(/\/+$/, "")}/v1/events`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-source": "edge",
          "x-site-key": cfg.siteKey,
          "x-timestamp": timestamp,
          "x-signature": await hmac(key, `${timestamp}.${body}`),
        },
        body,
        signal: AbortSignal.timeout(10_000),
      });
      // 4xx means our configuration is wrong; resending won't fix it.
      if (res.status >= 500 || res.status === 429) failed.push(...batch);
    } catch {
      failed.push(...batch);
    }
  }
  return failed;
}
