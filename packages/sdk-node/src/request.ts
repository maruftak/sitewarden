import { redactQuery, truncateUtf8, visitor, type ServerEvent, type Visitor } from "@soc/shared";

/** The parts of a Node or Fetch request the SDK reads. */
export interface RequestLike {
  method?: string;
  url?: string;
  originalUrl?: string;
  /** Set by Express and Fastify. */
  ip?: string;
  /** Express: filled only when "trust proxy" is on, so `ip` has been worked out for us. */
  ips?: string[];
  headers: Record<string, string | string[] | undefined> | Headers;
  socket?: { remoteAddress?: string };
}

export function header(req: RequestLike, name: string): string | undefined {
  const h = req.headers;
  if (typeof (h as Headers).get === "function") return (h as Headers).get(name) ?? undefined;
  const v = (h as Record<string, string | string[] | undefined>)[name];
  return Array.isArray(v) ? v.join(",") : v;
}

/** Vercel sets its country header itself, on every request. Elsewhere anyone could send it. */
const onVercel = () =>
  (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env
    ?.VERCEL === "1";

function visitorOf(req: RequestLike): Visitor {
  if (req.ips?.length && req.ip) return { ip: req.ip.slice(0, 64), viaCloudflare: false };
  // Fetch-style requests (Next.js middleware) have no socket: the platform's
  // router is in front, which is what a local proxy looks like.
  const remote = req.socket ? req.socket.remoteAddress : (req.ip ?? "127.0.0.1");
  const v = visitor({ remote, header: (name) => header(req, name) });
  return v.ip === "127.0.0.1" && !req.socket && !req.ip ? { ...v, ip: "unknown" } : v;
}

/**
 * The visitor's address. Forwarding headers can be forged, so they count only
 * when the connection comes from Cloudflare or a proxy on your own network.
 * If you've set Express's or Fastify's own "trust proxy", that decides. Hosts
 * with another setup can pass their own `clientIp` function.
 */
export const clientIp = (req: RequestLike): string => visitorOf(req).ip;

/** Path and query as sent. Split by hand: new URL() would tidy away the "../" an attacker sent. */
export function splitUrl(req: RequestLike): { path: string; query: string } {
  const raw = req.originalUrl ?? req.url ?? "/";
  const full = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i.exec(raw)?.[0].length ?? 0;
  const rest = raw.slice(full);
  const cut = rest.search(/[?#]/);
  return {
    path: (cut < 0 ? rest : rest.slice(0, cut)) || "/",
    query: cut >= 0 && rest[cut] === "?" ? (rest.slice(cut + 1).split("#", 1)[0] ?? "") : "",
  };
}

/** Request fields every event shares. The query string is redacted before it leaves. */
export function describeRequest(
  req: RequestLike,
  ipOf?: (req: RequestLike) => string,
): Pick<ServerEvent, "ip" | "method" | "path" | "query" | "ua" | "country"> {
  const { path, query } = splitUrl(req);
  const from = visitorOf(req);
  const country = from.viaCloudflare
    ? header(req, "cf-ipcountry")
    : onVercel()
      ? header(req, "x-vercel-ip-country")
      : undefined;
  return {
    ip: ipOf ? ipOf(req) : from.ip,
    method: (req.method ?? "GET").toUpperCase(),
    path: truncateUtf8(path, 2048),
    query: query ? redactQuery(query) : undefined,
    ua: header(req, "user-agent")?.slice(0, 512),
    country:
      country && /^[A-Z]{2}$/.test(country) && !["XX", "T1"].includes(country)
        ? country
        : undefined,
  };
}
