/**
 * HTTPS certificates from the public Certificate Transparency logs (crt.sh).
 * Workers can't read the certificate a site serves, so this finds the
 * newest valid certificate issued for the exact hostname.
 */
export const CT_LOG_URL = "https://crt.sh/";

export interface CertificateInfo {
  expiresAt: number;
  issuer: string;
  names: string[];
}

function covers(name: string, domain: string): boolean {
  if (name === domain) return true;
  if (!name.startsWith("*.")) return false;
  const rest = name.slice(1);
  return domain.endsWith(rest) && domain.split(".").length === name.split(".").length;
}

const utc = (s: unknown) =>
  Date.parse(/[zZ]$|[+-]\d\d:?\d\d$/.test(String(s)) ? String(s) : `${String(s)}Z`);

/** The newest valid certificate covering `domain`, from crt.sh's JSON. */
export function latestCertificate(
  entries: unknown,
  domain: string,
  now: number,
): CertificateInfo | null {
  if (!Array.isArray(entries)) return null;
  let best: CertificateInfo | null = null;
  for (const e of entries as Record<string, unknown>[]) {
    const names = String(e.name_value ?? "")
      .split("\n")
      .map((n) => n.trim().toLowerCase())
      .filter(Boolean);
    if (!names.some((n) => covers(n, domain))) continue;
    const notAfter = utc(e.not_after);
    const notBefore = utc(e.not_before);
    if (!Number.isFinite(notAfter) || (Number.isFinite(notBefore) && notBefore > now)) continue;
    if (best === null || notAfter > best.expiresAt) {
      best = {
        expiresAt: notAfter,
        issuer: String(e.issuer_name ?? "").slice(0, 200),
        names: names.slice(0, 20),
      };
    }
  }
  return best;
}

export const latestExpiry = (entries: unknown, domain: string, now: number): number | null =>
  latestCertificate(entries, domain, now)?.expiresAt ?? null;

export async function lookupCertificate(
  domain: string,
  now: number,
): Promise<CertificateInfo | null> {
  try {
    const url = `${CT_LOG_URL}?q=${encodeURIComponent(domain)}&output=json&exclude=expired`;
    const res = await fetch(url, {
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(8_000),
    });
    if (!res.ok) return null;
    return latestCertificate(await res.json(), domain, now);
  } catch {
    return null;
  }
}
