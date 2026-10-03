/**
 * DNS-over-HTTPS client (JSON API). Default resolver is Cloudflare 1.1.1.1;
 * tests and the offline E2E point `endpoint` at a local mock.
 */
export const DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query";

const TYPE_CODES = { A: 1, AAAA: 28, TXT: 16, CNAME: 5, PTR: 12, MX: 15 } as const;
export type RecordType = keyof typeof TYPE_CODES;

interface DohAnswer {
  name: string;
  type: number;
  data: string;
}

export class DnsError extends Error {
  override name = "DnsError";
  /**
   * True when our resolver could not be reached or answered garbage: a
   * platform-side fault, not evidence about the customer's domain.
   */
  constructor(
    message: string,
    readonly transient = false,
  ) {
    super(message);
  }
}

const DOH_TIMEOUT_MS = 4000;

export async function resolve(
  name: string,
  type: RecordType,
  endpoint: string = DEFAULT_DOH_URL,
): Promise<string[]> {
  const url = new URL(endpoint);
  url.searchParams.set("name", name);
  url.searchParams.set("type", type);
  let res: Response;
  try {
    res = await fetch(url, {
      headers: { accept: "application/dns-json" },
      signal: AbortSignal.timeout(DOH_TIMEOUT_MS),
    });
  } catch {
    throw new DnsError("DNS lookup failed", true);
  }
  if (!res.ok) throw new DnsError(`DNS lookup failed (${res.status})`, true);
  const body: unknown = await res.json().catch(() => null);
  if (typeof body !== "object" || body === null) throw new DnsError("DNS lookup failed", true);
  const { Status, Answer } = body as { Status?: number; Answer?: DohAnswer[] };
  if (Status === 3) return []; // NXDOMAIN
  if (Status !== 0) throw new DnsError("DNS lookup failed");
  return (Answer ?? [])
    .filter((a) => a.type === TYPE_CODES[type] && typeof a.data === "string")
    .map((a) => (type === "TXT" ? joinTxt(a.data) : a.data));
}

/** TXT data arrives as one or more quoted chunks: "abc" "def" -> abcdef. */
export function joinTxt(data: string): string {
  const chunks = data.match(/"((?:[^"\\]|\\.)*)"/g);
  if (!chunks) return data;
  return chunks.map((c) => c.slice(1, -1).replace(/\\(.)/g, "$1")).join("");
}
