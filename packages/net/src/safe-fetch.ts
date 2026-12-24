/**
 * Outbound fetch for scanner, verification and uptime (SPEC §12: SSRF).
 *
 * - https only (http only when asked, for the scanner's redirect check),
 *   default port, hostname must already be normalised.
 * - Every A/AAAA answer must be public before the request is made.
 * - Redirects followed manually, only to the same host or its www twin.
 * - Hard timeout and response-size cap.
 *
 * Residual risk: Workers resolve DNS again at connect time, so a rebinding
 * resolver could swap answers between check and connect. Cloudflare's edge
 * cannot reach private networks, which bounds the impact.
 */
import { resolve } from "./doh.ts";
import { isPublicIp } from "./ip.ts";

export interface SafeFetchOptions {
  dohUrl?: string;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  /** POST and friends never follow redirects (the body must not be replayed elsewhere). */
  method?: "GET" | "POST";
  body?: string;
  headers?: Record<string, string>;
  /** Allow http:// (the scanner checks that plain http redirects to https). */
  allowHttp?: boolean;
  /** GET follows same-site redirects unless this is false. */
  followRedirects?: boolean;
}

export interface SafeFetchResult {
  status: number;
  url: string;
  headers: Headers;
  body: string;
  truncated: boolean;
  /** Time from sending the final request to its response headers. */
  elapsedMs: number;
}

export class UnsafeTargetError extends Error {
  override name = "UnsafeTargetError";
}

const DEFAULTS = { timeoutMs: 5000, maxBytes: 256 * 1024, maxRedirects: 3 } as const;
const USER_AGENT =
  "Mozilla/5.0 (compatible; SiteWarden/1.0; +https://github.com/maruftak/sitewarden)";

function sameSite(a: string, b: string): boolean {
  const strip = (h: string) => h.replace(/^www\./, "");
  return strip(a) === strip(b);
}

export async function assertPublicHost(host: string, dohUrl?: string): Promise<void> {
  const [v4, v6] = await Promise.all([resolve(host, "A", dohUrl), resolve(host, "AAAA", dohUrl)]);
  // CNAME chains appear in Answer with other types; resolve() filters to A/AAAA only.
  const ips = [...v4, ...v6];
  if (ips.length === 0)
    throw new UnsafeTargetError(
      "This domain has no address yet. Check the spelling, or its DNS settings",
    );
  if (!ips.every(isPublicIp))
    throw new UnsafeTargetError("This domain points to a private address, which we never visit");
}

async function readCapped(
  res: Response,
  maxBytes: number,
): Promise<{ body: string; truncated: boolean }> {
  if (!res.body) return { body: "", truncated: false };
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let received = 0;
  let body = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return { body: body + decoder.decode(), truncated: false };
    received += value.byteLength;
    if (received > maxBytes) {
      await reader.cancel();
      const keep = value.byteLength - (received - maxBytes);
      return { body: body + decoder.decode(value.subarray(0, keep)), truncated: true };
    }
    body += decoder.decode(value, { stream: true });
  }
}

export async function safeFetch(
  input: string,
  opts: SafeFetchOptions = {},
): Promise<SafeFetchResult> {
  const { timeoutMs, maxBytes, maxRedirects } = { ...DEFAULTS, ...opts };
  const signal = AbortSignal.timeout(timeoutMs);
  let url = new URL(input);
  const originHost = url.hostname;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const scheme = url.protocol === "https:" || (opts.allowHttp && url.protocol === "http:");
    if (!scheme || url.port || url.username || url.password) {
      throw new UnsafeTargetError("Only plain https URLs are fetched");
    }
    if (!sameSite(url.hostname, originHost))
      throw new UnsafeTargetError("Redirect to another host");
    await assertPublicHost(url.hostname, opts.dohUrl);

    const method = opts.method ?? "GET";
    const started = Date.now();
    const res = await fetch(url, {
      method,
      redirect: "manual",
      signal,
      body: method === "GET" ? undefined : opts.body,
      headers: {
        "user-agent": USER_AGENT,
        accept: "text/html,text/plain;q=0.9,*/*;q=0.1",
        ...opts.headers,
      },
    });
    const elapsedMs = Date.now() - started;
    const follow = method === "GET" && opts.followRedirects !== false;
    if (res.status >= 300 && res.status < 400 && follow) {
      const location = res.headers.get("location");
      await res.body?.cancel();
      if (!location) throw new UnsafeTargetError("Redirect without location");
      url = new URL(location, url);
      continue;
    }
    const { body, truncated } = await readCapped(res, maxBytes);
    return {
      status: res.status,
      url: url.toString(),
      headers: res.headers,
      body,
      truncated,
      elapsedMs,
    };
  }
  throw new UnsafeTargetError("Too many redirects");
}
