/**
 * HTTPS certificate expiry (SPEC §10). Workers can't read the certificate a
 * site serves, so this asks the public Certificate Transparency logs (crt.sh)
 * for the newest certificate issued for the exact hostname. One site per
 * minute, so every site daily while there are fewer than 1,440.
 */
import { eq } from "drizzle-orm";
import { createDb, schema, type SiteRef } from "@soc/db";
import { jobsConfig, type Env } from "../env.ts";
import { notifyChannels } from "../lib/notify.ts";
import { siteList } from "./uptime.ts";

export const CT_LOG_URL = "https://crt.sh/";
export const WARN_MS = 14 * 86_400_000;
const DAY_MS = 86_400_000;

function covers(name: string, domain: string): boolean {
  if (name === domain) return true;
  if (!name.startsWith("*.")) return false;
  const rest = name.slice(1);
  return domain.endsWith(rest) && domain.split(".").length === name.split(".").length;
}

const utc = (s: unknown) =>
  Date.parse(/[zZ]$|[+-]\d\d:?\d\d$/.test(String(s)) ? String(s) : `${String(s)}Z`);

/** The latest expiry among valid certificates covering `domain`, or null. */
export function latestExpiry(entries: unknown, domain: string, now: number): number | null {
  if (!Array.isArray(entries)) return null;
  let best: number | null = null;
  for (const e of entries as Record<string, unknown>[]) {
    const names = String(e.name_value ?? "")
      .split("\n")
      .map((n) => n.trim().toLowerCase());
    if (!names.some((n) => covers(n, domain))) continue;
    const notAfter = utc(e.not_after);
    const notBefore = utc(e.not_before);
    if (!Number.isFinite(notAfter) || (Number.isFinite(notBefore) && notBefore > now)) continue;
    if (best === null || notAfter > best) best = notAfter;
  }
  return best;
}

export async function lookupExpiry(domain: string, now: number): Promise<number | null> {
  try {
    const url = `${CT_LOG_URL}?q=${encodeURIComponent(domain)}&output=json&exclude=expired`;
    const res = await fetch(url, {
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(8_000),
    });
    if (!res.ok) return null;
    return latestExpiry(await res.json(), domain, now);
  } catch {
    return null;
  }
}

/** Checks one site's certificate; warns its channels once per certificate within 14 days. */
export async function checkCertificate(env: Env, now: number): Promise<SiteRef | null> {
  const list = await siteList(env);
  const index = Math.floor((now % DAY_MS) / 60_000);
  const site = list[index];
  if (!site) return null;
  const db = createDb(env);
  const [state] = await db.jobs.uptimeStates([site]);
  // The first uptime check creates the row; certificates come after.
  if (!state) return site;
  const expiry = await lookupExpiry(site.domainAscii, now);
  if (expiry === null) return site;
  if (state.tlsExpiresAt !== expiry) {
    const scope = await db.forOrg(site.orgId).forSite(site.siteId);
    await scope.update(
      schema.uptimeState,
      { tlsExpiresAt: expiry },
      eq(schema.uptimeState.siteId, site.siteId),
    );
  }
  const marker = `cert:${site.siteId}`;
  if (expiry - now > WARN_MS || (await env.INTEL.get(marker)) === String(expiry)) return site;
  const days = Math.floor((expiry - now) / DAY_MS);
  const config = jobsConfig(env);
  await notifyChannels(
    env,
    config,
    site.orgId,
    {
      kind: "certificate",
      title:
        days < 0
          ? `${site.domainAscii}'s HTTPS certificate has expired`
          : `${site.domainAscii}'s HTTPS certificate expires in ${days} day${days === 1 ? "" : "s"}`,
      severity: "high",
      summary:
        "Visitors will see a security warning instead of your site. Renew the certificate (most hosts and Cloudflare do this for you; check that automatic renewal is on).",
      site: site.domainAscii,
      url: `${config.appOrigin}/o/${site.orgId}/sites/${site.siteId}/uptime`,
    },
    "high",
    now,
  );
  await env.INTEL.put(marker, String(expiry), { expirationTtl: 30 * 86_400 });
  return site;
}
