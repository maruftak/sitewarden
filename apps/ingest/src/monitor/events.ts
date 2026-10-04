/** Turning signed server events into what the detection engine sees. */
import { isHostingAsn, type BotClass, type DetectionEvent } from "@soc/detections";
import { redactQuery, truncateUtf8, type ServerEvent } from "@soc/shared";

export function toDetectionEvent(
  e: ServerEvent,
  source: "sdk" | "edge",
  bot: BotClass,
  now: number,
): DetectionEvent {
  return {
    // Receive time, not the customer's clock: windows can't be gamed by a skewed timestamp.
    ts: now,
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
  };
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
