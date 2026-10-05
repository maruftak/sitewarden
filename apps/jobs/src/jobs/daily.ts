/**
 * Once a day (06:07 UTC): refresh the Tor exit list the detection engine
 * reads, and tell the platform operator about yesterday's budget and usage
 * (SPEC §4 budget guard, §16 usage warnings at 70% and 90%).
 */
import { sendMail } from "@soc/notify";
import { fetchUsage, usageLines, usageWarning } from "@soc/shared";
import { jobsConfig, type Env } from "../env.ts";

/** The Tor Project's own list of exit addresses. */
export const TOR_LIST_URL = "https://check.torproject.org/torbulkexitlist";
export const TOR_KEY = "tor:exits";
/** A real list has well over a thousand; fewer means a broken download. */
const TOR_MIN = 100;
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-f:]{2,39}$/i;

export async function refreshTor(env: Env): Promise<number> {
  try {
    const res = await fetch(TOR_LIST_URL, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) return 0;
    const ips = (await res.text())
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => IPV4.test(l) || (l.includes(":") && IPV6.test(l)));
    if (ips.length < TOR_MIN) return 0;
    await env.INTEL.put(TOR_KEY, JSON.stringify([...new Set(ips)]));
    return ips.length;
  } catch {
    return 0;
  }
}

const dayOf = (ms: number) => new Date(ms).toISOString().slice(0, 10);

/** Emails the operator when yesterday hit the budget guard or 70%/90% of a free limit. */
export async function operatorWarnings(env: Env, now: number): Promise<string[]> {
  const config = jobsConfig(env);
  if (!config.ownerEmail) return [];
  const yesterday = dayOf(now - 86_400_000);
  const notes: string[] = [];
  const guard = await env.INTEL.get(`budget:${yesterday}`);
  if (guard) {
    notes.push(
      `The write-budget guard tripped on ${yesterday} at ${guard} rows: free sites were sampled at 25% for the rest of that day.`,
    );
  }
  if (config.cloudflare) {
    try {
      const lines = usageLines(await fetchUsage(config.cloudflare, yesterday));
      const level = usageWarning(lines);
      if (level) {
        notes.push(
          `Usage on ${yesterday} passed ${level}% of a free limit:`,
          ...lines.map(
            (l) =>
              `- ${l.label}: ${l.used.toLocaleString("en-GB")} of ${l.limit.toLocaleString("en-GB")} (${l.percent}%)`,
          ),
        );
      }
    } catch (err) {
      console.error("usage check failed", err instanceof Error ? err.name : "unknown");
    }
  }
  if (!notes.length) return [];
  await sendMail(config.mail, {
    to: config.ownerEmail,
    subject: `Free-tier check for ${yesterday}`,
    text: [...notes, "", `Usage page: ${config.appOrigin}/admin/usage`].join("\n"),
  });
  return notes;
}
