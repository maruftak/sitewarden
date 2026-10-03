/**
 * __Host- cookie shim (ADR 0005). Better Auth names secure cookies
 * "__Secure-sa.*". __Host- additionally forbids a Domain attribute, so a
 * sibling subdomain cannot plant ("toss") a session cookie on the app.
 *
 * Inbound: drop any "__Secure-sa.*" the browser sent (could be tossed),
 * then map "__Host-sa.*" back to the names Better Auth expects.
 * Outbound: rename "__Secure-sa.*" Set-Cookie headers to "__Host-sa.*".
 */
const AUTH_SECURE = "__Secure-sa.";
const AUTH_HOST = "__Host-sa.";

export function toAuthHeaders(source: Headers): Headers {
  const cookie = source.get("cookie");
  const headers = new Headers(source);
  if (!cookie) return headers;
  const kept = cookie
    .split(";")
    .map((p) => p.trim())
    .filter((p) => p && !p.startsWith(AUTH_SECURE))
    .map((p) => (p.startsWith(AUTH_HOST) ? AUTH_SECURE + p.slice(AUTH_HOST.length) : p));
  if (kept.length) headers.set("cookie", kept.join("; "));
  else headers.delete("cookie");
  return headers;
}

/** Note: transfers req's body to the returned request; read nothing from req afterwards. */
export function toAuthRequest(req: Request): Request {
  return new Request(req, { headers: toAuthHeaders(req.headers) });
}

export function toHostCookies(res: Response): Response {
  const setCookies = res.headers.getSetCookie();
  if (!setCookies.some((c) => c.startsWith(AUTH_SECURE))) return res;
  const out = new Response(res.body, res);
  out.headers.delete("set-cookie");
  for (const c of setCookies) {
    if (!c.startsWith(AUTH_SECURE)) {
      out.headers.append("set-cookie", c);
      continue;
    }
    const renamed = AUTH_HOST + c.slice(AUTH_SECURE.length);
    const attrs = renamed
      .split(";")
      .map((a) => a.trim())
      .filter((a) => !/^domain=/i.test(a) && !/^path=/i.test(a));
    out.headers.append("set-cookie", [...attrs, "Path=/"].join("; "));
  }
  return out;
}

/** Request headers as the browser would send them after applying res's Set-Cookie (Better Auth names). */
export function withResponseCookies(reqHeaders: Headers, res: Response): Headers {
  const jar = new Map<string, string>();
  for (const part of (reqHeaders.get("cookie") ?? "").split(";")) {
    const p = part.trim();
    const eq = p.indexOf("=");
    if (eq > 0) jar.set(p.slice(0, eq), p.slice(eq + 1));
  }
  for (const c of res.headers.getSetCookie()) {
    const [pair = ""] = c.split(";");
    const eq = pair.indexOf("=");
    if (eq > 0) jar.set(pair.slice(0, eq), pair.slice(eq + 1));
  }
  const headers = new Headers(reqHeaders);
  headers.set("cookie", [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
  return headers;
}
