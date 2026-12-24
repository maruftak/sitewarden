/**
 * Everything a server-side connector needs, as one thing to copy and paste:
 * where to send events, the site's public key, its secret key and the token
 * that proves who owns the website. With the token a connector answers the
 * ownership check itself, so nobody has to edit DNS.
 *
 *   sw1.<base64url of {"e": endpoint, "k": public key, "s": secret key, "v": token}>.<CRC-32>
 *
 * It contains the secret key, so it's as private as the key itself. The
 * checksum only catches a paste that lost its end; it isn't security. The PHP
 * and Python connectors read the same format (test/vectors/connection-code.json).
 */
import { PUBLIC_KEY_RE, SECRET_KEY_RE } from "./keys.ts";

export interface SiteConnection {
  /** Ingest address, origin only. */
  endpoint: string;
  siteKey: string;
  secretKey: string;
  /** Answers the ownership check at VERIFY_PATH. */
  verifyToken?: string;
}

const VERIFY_TOKEN_RE = /^[A-Za-z0-9_-]{8,128}$/;

function crc32(s: string): string {
  let crc = ~0;
  for (let i = 0; i < s.length; i++) {
    crc ^= s.charCodeAt(i);
    for (let bit = 0; bit < 8; bit++) crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
  }
  return (~crc >>> 0).toString(16).padStart(8, "0");
}

/** https anywhere, or plain http to this computer (development). */
export function ingestOrigin(address: string): string | null {
  try {
    const url = new URL(address);
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    return url.protocol === "https:" || (url.protocol === "http:" && local) ? url.origin : null;
  } catch {
    return null;
  }
}

export function connectionCode(c: SiteConnection): string {
  const json = JSON.stringify({ e: c.endpoint, k: c.siteKey, s: c.secretKey, v: c.verifyToken });
  const payload = btoa(json).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `sw1.${payload}.${crc32(payload)}`;
}

/** Null for anything that isn't a whole, valid code. */
export function readConnectionCode(code: string): SiteConnection | null {
  const m = /^sw1\.([A-Za-z0-9_-]{1,2000})\.([0-9a-f]{8})$/.exec(code.replace(/\s+/g, ""));
  if (!m?.[1] || crc32(m[1]) !== m[2]) return null;
  let raw: unknown;
  try {
    raw = JSON.parse(atob(m[1].replace(/-/g, "+").replace(/_/g, "/")));
  } catch {
    return null;
  }
  const { e, k, s, v } = (raw ?? {}) as Record<string, unknown>;
  if (typeof e !== "string" || typeof k !== "string" || typeof s !== "string") return null;
  const endpoint = ingestOrigin(e);
  if (!endpoint || !PUBLIC_KEY_RE.test(k) || !SECRET_KEY_RE.test(s)) return null;
  // A connector prints the token on the website, so only a plain one will do.
  const token = typeof v === "string" && VERIFY_TOKEN_RE.test(v) ? { verifyToken: v } : {};
  return { endpoint, siteKey: k, secretKey: s, ...token };
}
