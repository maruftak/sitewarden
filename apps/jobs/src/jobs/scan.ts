/**
 * Weekly, non-intrusive security scan of verified sites (SPEC §10): the GET
 * requests a browser would make, through the SSRF guard, about 30
 * subrequests in all. Results are stored as one scan_results row.
 */
import { createDb, schema, type SiteRef } from "@soc/db";
import { joinTxt, resolve, safeFetch, type SafeFetchResult } from "@soc/net";
import { newId } from "@soc/shared";
import { jobsConfig, type Env } from "../env.ts";
import {
  certificate,
  cookieFlags,
  emailSecurity,
  EXPOSED_FILES,
  exposedFile,
  grade,
  httpsRedirect,
  score,
  securityHeaders,
  versionDisclosure,
  type Finding,
  type Grade,
} from "./scan-checks.ts";

export const SCAN_EVERY_MS = 7 * 86_400_000;
/** "Scan now" asks via this KV flag, so the minute job only looks when someone asked. */
export const SCAN_REQUESTED_KEY = "scan:requested";
const DKIM_SELECTORS = ["google", "default", "selector1", "k1"] as const;
const HEADER_DUMP_MAX = 3_000;

export interface ScanOutcome {
  siteId: string;
  score: number;
  grade: Grade;
  findings: Finding[];
}

const safely = (p: Promise<SafeFetchResult>) => p.catch(() => null);

async function txt(name: string, dohUrl?: string): Promise<string[]> {
  try {
    return (await resolve(name, "TXT", dohUrl)).map(joinTxt);
  } catch {
    return [];
  }
}

function headerDump(h: Headers): Finding {
  const lines = [...h.entries()].map(([k, v]) => `${k}: ${v}`).join("\n");
  return {
    id: "headers",
    severity: "info",
    title: "Response headers",
    detail: lines.slice(0, HEADER_DUMP_MAX),
    fix: "",
  };
}

export async function runScan(env: Env, site: SiteRef, now: number): Promise<ScanOutcome> {
  const { dohUrl } = jobsConfig(env);
  const domain = site.domainAscii;
  const db = createDb(env);
  const [home, plain, files, spf, dmarc, dkim, states] = await Promise.all([
    safely(safeFetch(`https://${domain}/`, { dohUrl, timeoutMs: 10_000, maxBytes: 64 * 1024 })),
    safely(
      safeFetch(`http://${domain}/`, {
        dohUrl,
        allowHttp: true,
        followRedirects: false,
        maxBytes: 1024,
      }),
    ),
    Promise.all(
      EXPOSED_FILES.map((f) =>
        safely(
          safeFetch(`https://${domain}${f.path}`, {
            dohUrl,
            followRedirects: false,
            maxBytes: 4096,
          }),
        ),
      ),
    ),
    txt(domain, dohUrl),
    txt(`_dmarc.${domain}`, dohUrl),
    Promise.all(DKIM_SELECTORS.map((s) => txt(`${s}._domainkey.${domain}`, dohUrl))),
    db.jobs.uptimeStates([site]),
  ]);

  const findings: Finding[] = [];
  if (!home) {
    findings.push({
      id: "unreachable",
      severity: "high",
      title: "We couldn't load your home page",
      detail: `https://${domain}/ didn't answer, so header and cookie checks were skipped.`,
      fix: "Check the site is up and reachable over https.",
    });
  } else {
    findings.push(
      ...securityHeaders(home.headers),
      ...cookieFlags(home.headers.getSetCookie()),
      ...versionDisclosure(home.headers, home.body),
    );
  }
  findings.push(
    ...httpsRedirect(plain?.status ?? null, plain?.headers.get("location") ?? null, domain),
  );
  EXPOSED_FILES.forEach((f, i) => {
    const res = files[i];
    const hit = exposedFile(f, res?.status ?? null, res?.body ?? "");
    if (hit) findings.push(hit);
  });
  findings.push(
    ...emailSecurity({
      spf: spf.find((t) => /^v=spf1\b/i.test(t)) ?? null,
      dmarc: dmarc.find((t) => /^v=DMARC1\b/i.test(t)) ?? null,
      dkim: DKIM_SELECTORS.filter((_, i) => (dkim[i] ?? []).some((t) => /v=DKIM1|\bp=/i.test(t))),
    }),
    ...certificate(states[0]?.tlsExpiresAt ?? null, now),
  );
  const points = score(findings);
  const stored = home ? [...findings, headerDump(home.headers)] : findings;
  const scope = await db.forOrg(site.orgId).forSite(site.siteId);
  await scope.insert(schema.scanResults, {
    id: newId(now),
    ts: now,
    kind: "full",
    score: points,
    findings: stored,
  });
  return { siteId: site.siteId, score: points, grade: grade(points), findings };
}

/**
 * The minute job scans a site someone asked for (only when the KV flag says
 * so); the hourly job runs the weekly ones.
 */
export async function scanRequested(env: Env, now: number): Promise<ScanOutcome | null> {
  if (!(await env.INTEL.get(SCAN_REQUESTED_KEY))) return null;
  const site = await createDb(env).jobs.dueScan(now, SCAN_EVERY_MS, true);
  if (!site) {
    await env.INTEL.delete(SCAN_REQUESTED_KEY);
    return null;
  }
  return runScan(env, site, now);
}

export async function scanWeekly(env: Env, now: number): Promise<ScanOutcome | null> {
  const site = await createDb(env).jobs.dueScan(now, SCAN_EVERY_MS);
  return site ? runScan(env, site, now) : null;
}
