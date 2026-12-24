/** Turning signed server events into what the detection engine sees. */
import {
  isHostingAsn,
  loginOutcome,
  type BotClass,
  type DetectionEvent,
  type EventSource,
} from "@soc/detections";
import { redactQuery, truncateUtf8, type ServerEvent } from "@soc/shared";

/** Connectors hold routine traffic back for minutes; anything older than this was stuck in a queue. */
export const MAX_EVENT_AGE_MS = 15 * 60_000;

/**
 * When an event happened, on our clock. The signed X-Timestamp says how far
 * the sender's clock is off, so a wrong clock moves nothing, and an event is
 * never placed in the future or before the longest time a connector waits.
 */
export function eventTime(ts: number, sentAt: number, now: number): number {
  return Math.min(now, Math.max(now - MAX_EVENT_AGE_MS, ts + (now - sentAt)));
}

export function toDetectionEvent(
  e: ServerEvent,
  source: EventSource,
  bot: BotClass,
  ts: number,
): DetectionEvent {
  return {
    ts,
    source,
    type: e.type,
    ip: e.ip,
    country: e.country,
    asn: e.asn,
    ua: e.ua ? truncateUtf8(e.ua, 512) : undefined,
    method: e.method?.toUpperCase(),
    path: e.path ? truncateUtf8(e.path, 2048) : undefined,
    // Never trust the client to have redacted.
    query: e.query ? redactQuery(e.query) : undefined,
    status: e.status,
    identifierHash: e.identifierHash,
    identifierHint: e.identifierHint,
    reason: e.reason,
    bot,
    hosting: isHostingAsn(e.asn),
    tor: false,
    count: e.count ?? 1,
    spanMs: e.spanMs,
    contentType: e.contentType,
    loginPage: e.loginPage,
  };
}

/**
 * A sign-in read from traffic alone, for sites whose connector can't report
 * logins itself. Null when the request isn't one or its outcome isn't certain.
 */
export function loginFromTraffic(e: DetectionEvent): DetectionEvent | null {
  if (e.source !== "edge" && e.source !== "logs") return null;
  const type = loginOutcome(e);
  return type ? { ...e, type, query: undefined, reason: "seen on the login page" } : null;
}

/** Auth and admin events are stored even without a match (SPEC §8 step 7). */
export function isAccountEvent(e: Pick<DetectionEvent, "type">): boolean {
  return e.type.startsWith("auth.") || e.type.startsWith("account.") || e.type === "admin.action";
}

const LOGIN_OR_ADMIN =
  /\/(wp-login\.php|wp-admin|login|signin|sign-in|admin|administrator|user\/login|xmlrpc\.php)(\/|$|\?)/i;

export function targetsLoginOrAdmin(e: Pick<DetectionEvent, "type" | "path">): boolean {
  return e.type.startsWith("auth.") || LOGIN_OR_ADMIN.test(e.path ?? "");
}
