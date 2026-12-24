/** Turning signed server events into what the detection engine sees. */
import {
  isHostingAsn,
  isWrongPassword,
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

/** How long a wrong password is remembered, to recognise the right one after it. */
const TOLD_WRONG_MS = 60 * 60_000;
const MAX_TOLD_WRONG = 5_000;

/**
 * Reads sign-ins from traffic alone, for sites that don't report logins
 * themselves (the WordPress plugin does, and so can the Node package).
 */
export class LoginReader {
  /** Address and login page -> when that page last said "wrong password" to it. */
  private toldWrong = new Map<string, number>();

  /** Null when the request isn't a sign-in, or its outcome isn't certain. */
  read(e: DetectionEvent): DetectionEvent | null {
    if (e.source === "wordpress") return null;
    const key = `${e.ip} ${e.path}`;
    const type = loginOutcome(e, e.ts - (this.toldWrong.get(key) ?? 0) < TOLD_WRONG_MS);
    if (isWrongPassword(e)) {
      this.toldWrong.delete(key);
      this.toldWrong.set(key, e.ts);
      if (this.toldWrong.size > MAX_TOLD_WRONG) {
        const oldest = this.toldWrong.keys().next().value;
        if (oldest !== undefined) this.toldWrong.delete(oldest);
      }
    }
    return type ? { ...e, type, query: undefined, reason: "seen on the login page" } : null;
  }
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
