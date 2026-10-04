import { hmacHex } from "./crypto.ts";

/**
 * Usernames and emails never leave the customer's server (SPEC §6): the SDK
 * sends an HMAC keyed by the site's signing key, so the platform can
 * correlate attempts on one account without being able to read it.
 */
export function hashIdentifier(signingKey: string, identifier: string): Promise<string> {
  return hmacHex(signingKey, `id:v1:${identifier.trim().toLowerCase()}`);
}

/** "jane@gmail.com" -> "j***@g***.com"; "admin" -> "a***". */
export function maskIdentifier(identifier: string): string {
  const id = identifier.trim();
  const at = id.lastIndexOf("@");
  if (at > 0) {
    const domain = id.slice(at + 1);
    const dot = domain.lastIndexOf(".");
    const tld = dot > 0 ? domain.slice(dot) : "";
    return `${id[0]}***@${domain[0] ?? ""}***${tld}`.slice(0, 64);
  }
  return id ? `${id[0]}***` : "";
}
