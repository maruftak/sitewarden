/**
 * HTTPS certificate expiry (SPEC §10). Workers can't read the certificate a
 * site serves, so this asks the public Certificate Transparency logs (crt.sh,
 * then Cert Spotter) for the newest certificate issued for the exact hostname. One site per
 * minute, so every site daily while there are fewer than 1,440.
 */
import { eq } from "drizzle-orm";
import { createDb, schema, type SiteRef } from "@soc/db";
import { lookupCertificate } from "@soc/scanner";
import { jobsConfig, type Env } from "../env.ts";
import { notifyChannels } from "../lib/notify.ts";
import { siteList } from "./uptime.ts";

export { CERTSPOTTER_URL, CT_LOG_URL, latestExpiry } from "@soc/scanner";

/** Null when the logs hold no certificate or don't answer: the stored expiry stays. */
export async function lookupExpiry(domain: string, now: number): Promise<number | null> {
  const cert = await lookupCertificate(domain, now).catch(() => null);
  return cert?.expiresAt ?? null;
}

const DAY_MS = 86_400_000;
export const WARN_MS = 14 * DAY_MS;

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
