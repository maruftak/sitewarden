/**
 * HTTPS certificates from the public Certificate Transparency logs. Workers
 * can't read the certificate a site serves, so this finds the newest valid
 * certificate issued for the exact hostname: crt.sh first, then Cert Spotter,
 * because crt.sh is often down.
 */
export const CT_LOG_URL = "https://crt.sh/";
export const CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances";

/** Neither log answered: the certificate is unknown, not missing. */
export class CertificateLogsUnavailable extends Error {
  override name = "CertificateLogsUnavailable";
}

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

async function getJson(url: string): Promise<unknown> {
  try {
    const res = await fetch(url, {
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(8_000),
    });
    return res.ok ? await res.json() : undefined;
  } catch {
    return undefined;
  }
}

/** Cert Spotter's issuances in crt.sh's shape, revoked ones dropped. */
function fromCertSpotter(entries: unknown): Record<string, unknown>[] | undefined {
  if (!Array.isArray(entries)) return undefined;
  return (entries as Record<string, unknown>[])
    .filter((e) => e.revoked !== true)
    .map((e) => ({
      name_value: Array.isArray(e.dns_names) ? e.dns_names.join("\n") : "",
      not_before: e.not_before,
      not_after: e.not_after,
      issuer_name: (e.issuer as { name?: unknown } | null | undefined)?.name ?? "",
    }));
}

/**
 * The newest valid certificate for `domain`, or null when the logs hold none.
 * Throws CertificateLogsUnavailable when neither log answers, so an outage is
 * never reported as a missing certificate.
 */
export async function lookupCertificate(
  domain: string,
  now: number,
): Promise<CertificateInfo | null> {
  const q = encodeURIComponent(domain);
  const crt = await getJson(`${CT_LOG_URL}?q=${q}&output=json&exclude=expired`);
  if (Array.isArray(crt)) return latestCertificate(crt, domain, now);
  const spotter = fromCertSpotter(
    await getJson(
      `${CERTSPOTTER_URL}?domain=${q}&match_wildcards=true&expand=dns_names&expand=issuer`,
    ),
  );
  if (spotter) return latestCertificate(spotter, domain, now);
  throw new CertificateLogsUnavailable("no certificate log answered");
}
