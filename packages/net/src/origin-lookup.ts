/**
 * IP-to-ASN and country from Team Cymru's free DNS service (origin.asn.cymru.com).
 * One TXT lookup gives both, so connectors that can't tell us where a visitor is
 * (the WordPress plugin, the log agent, Node off Cloudflare) still get the
 * country the geo login rules need. Lookups are cached by the caller; Team Cymru
 * asks that heavy users switch to their bulk interface, which per-IP caching and
 * our auth-only scope keep us well below.
 */
import { resolve } from "./doh.ts";
import { reverseDnsName } from "./ip.ts";

export interface Origin {
  /** The first/origin AS number, if the answer named one. */
  asn?: number;
  /** ISO 3166-1 alpha-2, upper-case. */
  country?: string;
}

/**
 * The Team Cymru query name for an address: the same reversed labels as a PTR
 * query, under origin.asn.cymru.com (IPv4) or origin6.asn.cymru.com (IPv6).
 */
export function cymruName(ip: string): string | null {
  const ptr = reverseDnsName(ip);
  if (!ptr) return null;
  if (ptr.endsWith(".in-addr.arpa")) {
    return `${ptr.slice(0, -".in-addr.arpa".length)}.origin.asn.cymru.com`;
  }
  if (ptr.endsWith(".ip6.arpa")) {
    return `${ptr.slice(0, -".ip6.arpa".length)}.origin6.asn.cymru.com`;
  }
  return null;
}

/**
 * Parses one Team Cymru TXT answer:
 *   "23028 | 216.90.108.0/24 | US | arin | 1998-09-25"
 * The AS field may list several ("23028 1234"); the first is the origin.
 */
export function parseOrigin(txt: string): Origin {
  const fields = txt.split("|").map((f) => f.trim());
  const out: Origin = {};
  const asn = Number.parseInt(fields[0]?.split(/\s+/)[0] ?? "", 10);
  if (Number.isInteger(asn) && asn > 0) out.asn = asn;
  const cc = fields[2]?.toUpperCase();
  if (cc && /^[A-Z]{2}$/.test(cc)) out.country = cc;
  return out;
}

/**
 * Looks up an address's origin AS and country. Returns null when the address
 * isn't one we can map (private, malformed) or nothing was found; throws only
 * what `resolve` throws (a DnsError the caller already handles).
 */
export async function lookupOrigin(ip: string, dohUrl?: string): Promise<Origin | null> {
  const name = cymruName(ip);
  if (!name) return null;
  const answers = await resolve(name, "TXT", dohUrl);
  const first = answers[0];
  if (!first) return null;
  const origin = parseOrigin(first);
  return origin.asn === undefined && origin.country === undefined ? null : origin;
}
