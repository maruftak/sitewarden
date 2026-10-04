import { redactQuery, type ServerEvent } from "@soc/shared";

/** The parts of a Node or Fetch request the SDK reads. */
export interface RequestLike {
  method?: string;
  url?: string;
  originalUrl?: string;
  ip?: string;
  headers: Record<string, string | string[] | undefined> | Headers;
  socket?: { remoteAddress?: string };
}

export function header(req: RequestLike, name: string): string | undefined {
  const h = req.headers;
  if (typeof (h as Headers).get === "function") return (h as Headers).get(name) ?? undefined;
  const v = (h as Record<string, string | string[] | undefined>)[name];
  return Array.isArray(v) ? v[0] : v;
}

/**
 * Visitor IP: Cloudflare's header if present, then the framework's own (which
 * respects your trust-proxy setting), then the first X-Forwarded-For hop.
 */
export function clientIp(req: RequestLike): string {
  return (
    header(req, "cf-connecting-ip") ??
    req.ip ??
    header(req, "x-forwarded-for")?.split(",")[0]?.trim() ??
    req.socket?.remoteAddress ??
    "unknown"
  ).slice(0, 64);
}

/** Request fields every event shares. The query string is redacted before it leaves. */
export function describeRequest(
  req: RequestLike,
): Pick<ServerEvent, "ip" | "method" | "path" | "query" | "ua" | "country"> {
  const raw = req.originalUrl ?? req.url ?? "/";
  const url = new URL(raw, "http://local");
  const country = header(req, "cf-ipcountry");
  return {
    ip: clientIp(req),
    method: (req.method ?? "GET").toUpperCase(),
    path: url.pathname,
    query: url.search ? redactQuery(url.search) : undefined,
    ua: header(req, "user-agent"),
    country: country && /^[A-Z]{2}$/.test(country) && country !== "XX" ? country : undefined,
  };
}
