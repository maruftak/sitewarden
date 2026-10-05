/**
 * Outbound fetch for scanner, verification and uptime (SPEC §12: SSRF).
 *
 * - https only, default port, hostname must already be normalised.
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
}

export interface SafeFetchResult {
  status: number;
  url: string;
  headers: Headers;
  body: string;
  truncated: boolean;
}

export class UnsafeTargetError extends Error {
  override name = "UnsafeTargetError";
}

const DEFAULTS = { timeoutMs: 5000, maxBytes: 256 * 1024, maxRedirects: 3 } as const;
const USER_AGENT = "Mozilla/5.0 (compatible; SOCPlatformVerifier/1.0)";

function sameSite(a: string, b: string): boolean {
  const strip = (h: string) => h.replace(/^www\./, "");
  return strip(a) === strip(b);
}

export async function assertPublicHost(host: string, dohUrl?: string): Promise<void> {
  const [v4, v6] = await Promise.all([resolve(host, "A", dohUrl), resolve(host, "AAAA", dohUrl)]);
  // CNAME chains appear in Answer with other types; resolve() filters to A/AAAA only.
  const ips = [...v4, ...v6];
  if (ips.length === 0) throw new UnsafeTargetError("Domain does not resolve");
  if (!ips.every(isPublicIp)) throw new UnsafeTargetError("Domain resolves to a private address");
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
    if (url.protocol !== "https:" || url.port || url.username || url.password) {
      throw new UnsafeTargetError("Only plain https URLs are fetched");
    }
    if (!sameSite(url.hostname, originHost))
      throw new UnsafeTargetError("Redirect to another host");
    await assertPublicHost(url.hostname, opts.dohUrl);

    const method = opts.method ?? "GET";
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
    if (res.status >= 300 && res.status < 400 && method === "GET") {
      const location = res.headers.get("location");
      await res.body?.cancel();
      if (!location) throw new UnsafeTargetError("Redirect without location");
      url = new URL(location, url);
      continue;
    }
    const { body, truncated } = await readCapped(res, maxBytes);
    return { status: res.status, url: url.toString(), headers: res.headers, body, truncated };
  }
  throw new UnsafeTargetError("Too many redirects");
}
