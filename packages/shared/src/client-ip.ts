/**
 * Whose request is this? Behind a proxy, a server sees the proxy's address
 * and has to take the visitor's from a header, and headers can be forged. An
 * attacker who can choose their address dodges every per-address rule, and
 * can get someone else blamed or blocked. So a header counts only when the
 * machine that handed us the request is one that sets it.
 *
 * The same rules exist in the PHP and Python connectors;
 * test/vectors/client-ip.json keeps them in step.
 */
import { CLOUDFLARE_RANGES } from "./cloudflare-ranges.ts";

/** An address as 16 bytes; IPv4 as its IPv6-mapped form. Null if it isn't one. */
export function parseIp(input: string): Uint8Array | null {
  const ip = input.trim();
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const parts = v4.slice(1).map(Number);
    if (parts.some((n) => n > 255)) return null;
    return Uint8Array.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, ...parts]);
  }
  if (!ip.includes(":")) return null;
  let s = ip.split("%", 1)[0] ?? "";
  // A dotted tail ("::ffff:203.0.113.7") becomes two ordinary groups.
  const dotted = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (dotted) {
    const tail = parseIp(dotted[2] ?? "");
    if (!tail) return null;
    const group = (i: number) => (((tail[i] ?? 0) << 8) | (tail[i + 1] ?? 0)).toString(16);
    s = `${dotted[1]}${group(12)}:${group(14)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = [...left, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...right];
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  return Uint8Array.from(groups.flatMap((g) => [parseInt(g, 16) >> 8, parseInt(g, 16) & 255]));
}

const isMapped = (b: Uint8Array) => b.subarray(0, 10).every((x) => x === 0) && b[10] === 255 && b[11] === 255; // prettier-ignore

/** One spelling per address: IPv4 stays dotted, IPv6 is lower case as given. */
function tidy(ip: string, bytes: Uint8Array): string {
  if (isMapped(bytes)) return [...bytes.subarray(12)].join(".");
  return (ip.trim().split("%", 1)[0] ?? "").toLowerCase();
}

export function inRange(ip: Uint8Array, cidr: string): boolean {
  const [base = "", bitsText = ""] = cidr.split("/");
  const net = parseIp(base);
  if (!net || isMapped(net) !== isMapped(ip)) return false;
  const bits = Number(bitsText) + (isMapped(net) ? 96 : 0);
  for (let i = 0; i < 16; i++) {
    const left = bits - i * 8;
    if (left <= 0) return true;
    const mask = left >= 8 ? 255 : (255 << (8 - left)) & 255;
    if (((ip[i] ?? 0) & mask) !== ((net[i] ?? 0) & mask)) return false;
  }
  return true;
}

/** Loopback, private, link-local and carrier-grade NAT: a proxy on our own side. */
const LOCAL_RANGES = [
  "127.0.0.0/8",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "169.254.0.0/16",
  "100.64.0.0/10",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
] as const;

const isLocal = (b: Uint8Array) => LOCAL_RANGES.some((r) => inRange(b, r));
const isCloudflare = (b: Uint8Array) => CLOUDFLARE_RANGES.some((r) => inRange(b, r));

export interface Connection {
  /** The address the connection came from (REMOTE_ADDR, socket.remoteAddress). */
  remote: string | undefined;
  /** A request header by its lower-case name. */
  header: (name: string) => string | undefined;
}

export interface Visitor {
  ip: string;
  /** The request came through Cloudflare, so its other headers (CF-IPCountry) count too. */
  viaCloudflare: boolean;
}

/**
 * The visitor: the connection's own address, unless it came from this
 * network's proxy or from Cloudflare. Then X-Forwarded-For is read from the
 * right, the end our side wrote, past every proxy we know, to the first
 * address we don't.
 */
export function visitor({ remote, header }: Connection): Visitor {
  const direct = (ip: string): Visitor => ({ ip, viaCloudflare: false });
  const peer = parseIp(remote ?? "");
  if (!peer || !remote) return direct("unknown");
  const cloudflare = (proxy: string): Visitor => {
    const sent = header("cf-connecting-ip") ?? "";
    const bytes = parseIp(sent);
    return { ip: bytes ? tidy(sent, bytes) : proxy, viaCloudflare: true };
  };
  if (isCloudflare(peer)) return cloudflare(tidy(remote, peer));
  if (!isLocal(peer)) return direct(tidy(remote, peer));
  const hops = (header("x-forwarded-for") ?? "").split(",").slice(-20).reverse();
  for (const hop of hops) {
    const bytes = parseIp(hop);
    // Something unreadable: everything to its left is unvouched for.
    if (!bytes) break;
    if (isLocal(bytes)) continue;
    return isCloudflare(bytes) ? cloudflare(tidy(hop, bytes)) : direct(tidy(hop, bytes));
  }
  const real = header("x-real-ip") ?? "";
  const bytes = parseIp(real);
  return direct(bytes && !isLocal(bytes) ? tidy(real, bytes) : tidy(remote, peer));
}

/**
 * Whether an address stands for one visitor. "unknown" and proxies don't:
 * everybody behind them looks the same, so nothing may be counted per address.
 */
export function isVisitorAddress(ip: string): boolean {
  const bytes = parseIp(ip);
  return bytes !== null && !isLocal(bytes) && !isCloudflare(bytes);
}
