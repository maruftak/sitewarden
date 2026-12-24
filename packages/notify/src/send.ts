import { safeFetch } from "@soc/net";
import type { ChannelConfig } from "./channels.ts";
import { sendMail, type MailConfig } from "./mail.ts";
import {
  discordBody,
  plainText,
  slackBody,
  subject,
  telegramBody,
  webhookBody,
  type Alert,
} from "./message.ts";

export interface DeliveryDeps {
  mail: MailConfig;
  telegramToken?: string;
  /** Local/test Telegram API base (api.telegram.org otherwise). */
  telegramApi?: string;
  /** Local/test DNS-over-HTTPS resolver for the SSRF guard. */
  dohUrl?: string;
  now?: number;
}

const TELEGRAM_API = "https://api.telegram.org";

export class DeliveryError extends Error {
  override name = "DeliveryError";
}

const enc = new TextEncoder();

async function hmacHex(key: string, msg: string): Promise<string> {
  const k = await crypto.subtle.importKey(
    "raw",
    enc.encode(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return Array.from(new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(msg))), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

/**
 * Webhook receivers verify: X-SiteWarden-Signature: t=<unix ms>,v1=hex(HMAC-SHA256(secret, `${t}.${body}`)).
 */
export async function webhookSignature(secret: string, t: number, body: string): Promise<string> {
  return `t=${t},v1=${await hmacHex(secret, `${t}.${body}`)}`;
}

async function post(
  url: string,
  body: string,
  deps: DeliveryDeps,
  headers: Record<string, string> = {},
) {
  // Every outbound alert goes through the SSRF guard (SPEC §12): public HTTPS
  // hosts only, no redirects for POSTs, short timeout, small response cap.
  const res = await safeFetch(url, {
    method: "POST",
    body,
    headers: { "content-type": "application/json", ...headers },
    dohUrl: deps.dohUrl,
    timeoutMs: 8000,
    maxBytes: 4096,
  });
  if (res.status < 200 || res.status >= 300)
    throw new DeliveryError(`Delivery failed (${res.status})`);
}

/** Sends one alert. Throws DeliveryError (or a network error) on failure. */
export async function deliver(
  config: ChannelConfig,
  alert: Alert,
  deps: DeliveryDeps,
): Promise<void> {
  const now = deps.now ?? Date.now();
  switch (config.type) {
    case "email":
      return sendMail(deps.mail, {
        to: config.to,
        subject: subject(alert),
        text: plainText(alert),
      });
    case "slack":
      return post(config.url, slackBody(alert), deps);
    case "discord":
      return post(config.url, discordBody(alert), deps);
    case "webhook": {
      const body = webhookBody(alert, now);
      return post(config.url, body, deps, {
        "x-sitewarden-signature": await webhookSignature(config.secret, now, body),
      });
    }
    case "telegram": {
      if (!deps.telegramToken) throw new DeliveryError("Telegram isn't configured on this server");
      const api = (deps.telegramApi ?? TELEGRAM_API).replace(/\/+$/, "");
      const res = await fetch(`${api}/bot${deps.telegramToken}/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: telegramBody(config.chatId, alert),
        signal: AbortSignal.timeout(8000),
      });
      if (!res.ok) throw new DeliveryError(`Telegram refused the message (${res.status})`);
    }
  }
}
