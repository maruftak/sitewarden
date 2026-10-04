/**
 * Allow and block lists (SPEC §7 "lists", §9.4, §11). Allowlisted sources are
 * suppressed entirely; block entries feed the edge connector's block mode.
 */
export type ListMatch = "ip" | "cidr" | "asn" | "country" | "user_agent";

export interface ListEntry {
  match: ListMatch;
  value: string;
  expiresAt?: number | null;
}

export interface ListSubject {
  ip?: string;
  asn?: number;
  country?: string;
  ua?: string;
}

function v4(ip: string): number | null {
  const p = ip.split(".");
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  return p.reduce((n, x) => n * 256 + Number(x), 0);
}

function v6(ip: string): bigint | null {
  if (!ip.includes(":")) return null;
  const [head = "", tail = ""] = ip.split("::");
  if (ip.split("::").length > 2) return null;
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = ip.includes("::")
    ? [...h, ...Array<string>(8 - h.length - t.length).fill("0"), ...t]
    : h;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  return groups.reduce((n, g) => (n << 16n) | BigInt(parseInt(g, 16)), 0n);
}

/** True when ip is inside cidr ("203.0.113.0/24", "2001:db8::/32"). */
export function inCidr(ip: string, cidr: string): boolean {
  const [base = "", bitsRaw = ""] = cidr.split("/");
  const bits = Number(bitsRaw);
  const a4 = v4(ip);
  const b4 = v4(base);
  if (a4 !== null && b4 !== null) {
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (a4 & mask) >>> 0 === (b4 & mask) >>> 0;
  }
  const a6 = v6(ip);
  const b6 = v6(base);
  if (a6 === null || b6 === null || !Number.isInteger(bits) || bits < 0 || bits > 128) return false;
  const shift = BigInt(128 - bits);
  return a6 >> shift === b6 >> shift;
}

export function matchesEntry(s: ListSubject, e: ListEntry, now = Date.now()): boolean {
  if (e.expiresAt && e.expiresAt <= now) return false;
  switch (e.match) {
    case "ip":
      return Boolean(s.ip) && s.ip?.toLowerCase() === e.value.toLowerCase();
    case "cidr":
      return Boolean(s.ip) && inCidr(s.ip ?? "", e.value);
    case "asn":
      return s.asn !== undefined && String(s.asn) === e.value.replace(/^as/i, "");
    case "country":
      return Boolean(s.country) && s.country === e.value.toUpperCase();
    case "user_agent":
      return (
        Boolean(s.ua) &&
        e.value.length >= 3 &&
        (s.ua ?? "").toLowerCase().includes(e.value.toLowerCase())
      );
  }
}

export function matchesAny(
  s: ListSubject,
  entries: readonly ListEntry[],
  now = Date.now(),
): boolean {
  return entries.some((e) => matchesEntry(s, e, now));
}

/** Validates a list value for its kind; returns a cleaned value or null. */
export function cleanListValue(match: ListMatch, raw: string): string | null {
  const v = raw.trim();
  switch (match) {
    case "ip":
      return v4(v) !== null || v6(v) !== null ? v.toLowerCase() : null;
    case "cidr": {
      const [base = "", bits = ""] = v.split("/");
      const max = v4(base) !== null ? 32 : v6(base) !== null ? 128 : -1;
      return max > 0 && /^\d{1,3}$/.test(bits) && Number(bits) <= max
        ? `${base.toLowerCase()}/${Number(bits)}`
        : null;
    }
    case "asn": {
      const n = v.replace(/^as/i, "");
      return /^\d{1,10}$/.test(n) && Number(n) <= 4_294_967_295 ? n : null;
    }
    case "country":
      return /^[a-z]{2}$/i.test(v) ? v.toUpperCase() : null;
    case "user_agent":
      return v.length >= 3 && v.length <= 200 ? v : null;
  }
}
