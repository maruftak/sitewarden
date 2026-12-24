import { classifyBot } from "@soc/detections";
import { redactQuery, truncateUtf8, type ServerEvent } from "@soc/shared";

/** Cloudflare's view of the visitor, forwarded so the platform needn't look the IP up. */
export interface CfInfo {
  country?: unknown;
  asn?: unknown;
}

export function geo(cf: CfInfo | undefined): Pick<ServerEvent, "country" | "asn"> {
  return {
    country:
      typeof cf?.country === "string" && /^[A-Z]{2}$/.test(cf.country) ? cf.country : undefined,
    asn: typeof cf?.asn === "number" ? cf.asn : undefined,
  };
}

/** One proxied request, with the query redacted before it leaves your account. */
export function requestEvent(
  request: Request,
  response: Response,
  startMs: number,
  now = Date.now(),
  logins: readonly string[] = [],
): ServerEvent {
  const url = new URL(request.url);
  const header = response.headers.get("content-length");
  const len = header === null ? Number.NaN : Number(header);
  const page = url.pathname.replace(/(.)\/+$/, "$1").toLowerCase();
  return {
    type: "request",
    ts: now,
    ip: request.headers.get("cf-connecting-ip") ?? "unknown",
    method: request.method,
    path: truncateUtf8(url.pathname, 2048),
    query: url.search ? redactQuery(url.search) : undefined,
    status: response.status,
    ua: truncateUtf8(request.headers.get("user-agent") ?? "", 512) || undefined,
    durationMs: Math.max(0, now - startMs),
    bytes: Number.isFinite(len) && len >= 0 ? len : undefined,
    contentType: response.headers.get("content-type")?.split(";")[0]?.trim().slice(0, 64),
    // Exactly the page itself: /admin is, /admin/settings isn't.
    loginPage: logins.some((p) => p.toLowerCase() === page) || undefined,
    ...geo(request.cf as CfInfo | undefined),
  };
}

const SUSPICIOUS_QUERY =
  /['"<>;(){}`$\\]|\.\.|%2e%2e|%27|%22|%3c|%3e|%00|union\s|select\s|<script|jndi:/i;
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export function loginPaths(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((p) => p.trim())
    .filter((p) => p.startsWith("/"));
}

/**
 * Worth sending promptly and on its own: errors, writes, login pages,
 * suspicious query strings and known attack tools. Everything else is routine
 * traffic, folded into counts before it leaves (ADR 0004 §4).
 */
export function isUrgent(e: ServerEvent, logins: readonly string[]): boolean {
  if (e.type !== "request") return e.type !== "pageview";
  if ((e.status ?? 0) >= 400) return true;
  if (!SAFE_METHODS.has((e.method ?? "GET").toUpperCase())) return true;
  const path = (e.path ?? "/").toLowerCase();
  if (logins.some((p) => path === p.toLowerCase() || path.startsWith(`${p.toLowerCase()}/`)))
    return true;
  if (e.query && SUSPICIOUS_QUERY.test(decodeSafe(e.query))) return true;
  return classifyBot({ userAgent: e.ua, asn: e.asn }) === "scanner";
}

function decodeSafe(s: string): string {
  try {
    return `${s} ${decodeURIComponent(s)}`;
  } catch {
    return s;
  }
}

/** Routine requests that share these fields become one event with a count. */
export function bucketKey(e: ServerEvent): string {
  return [e.ip, e.method, e.path, e.status, e.ua, e.country, e.asn].join("|");
}
