/**
 * Today's free-tier usage from Cloudflare's GraphQL Analytics API (SPEC §16:
 * usage page and 70%/90% warnings). Needs an account API token with
 * Analytics read. Field names follow Cloudflare's public schema; check them
 * on the first deploy (PROGRESS owner items).
 */
import { FREE_TIER } from "./limits.ts";

export interface Usage {
  /** UTC day, YYYY-MM-DD. */
  day: string;
  d1RowsRead: number;
  d1RowsWritten: number;
  workersRequests: number;
}

export interface UsageLine {
  key: "d1RowsRead" | "d1RowsWritten" | "workersRequests";
  label: string;
  used: number;
  limit: number;
  /** 0..100+, rounded down. */
  percent: number;
}

export const USAGE_WARN_AT = [70, 90] as const;

const QUERY = `query Usage($account: string!, $day: Date!) {
  viewer {
    accounts(filter: { accountTag: $account }) {
      d1AnalyticsAdaptiveGroups(limit: 1000, filter: { date: $day }) {
        sum { rowsRead rowsWritten }
      }
      workersInvocationsAdaptive(limit: 1000, filter: { date: $day }) {
        sum { requests }
      }
    }
  }
}`;

interface Sum {
  sum?: Record<string, number | undefined>;
}

const total = (groups: Sum[] | undefined, field: string) =>
  (groups ?? []).reduce((n, g) => n + (Number(g.sum?.[field]) || 0), 0);

export async function fetchUsage(
  opts: { accountId: string; apiToken: string; fetch?: typeof fetch },
  day: string,
): Promise<Usage> {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) throw new Error("invalid day");
  const res = await (opts.fetch ?? fetch)("https://api.cloudflare.com/client/v4/graphql", {
    method: "POST",
    headers: { authorization: `Bearer ${opts.apiToken}`, "content-type": "application/json" },
    body: JSON.stringify({ query: QUERY, variables: { account: opts.accountId, day } }),
    signal: AbortSignal.timeout(8_000),
  });
  if (!res.ok) throw new Error(`Usage query failed (${res.status})`);
  const body = (await res.json()) as {
    data?: {
      viewer?: {
        accounts?: {
          d1AnalyticsAdaptiveGroups?: Sum[];
          workersInvocationsAdaptive?: Sum[];
        }[];
      };
    };
    errors?: unknown[];
  };
  if (body.errors?.length) throw new Error("Usage query was rejected");
  const account = body.data?.viewer?.accounts?.[0];
  return {
    day,
    d1RowsRead: total(account?.d1AnalyticsAdaptiveGroups, "rowsRead"),
    d1RowsWritten: total(account?.d1AnalyticsAdaptiveGroups, "rowsWritten"),
    workersRequests: total(account?.workersInvocationsAdaptive, "requests"),
  };
}

export function usageLines(u: Usage): UsageLine[] {
  const line = (key: UsageLine["key"], label: string, limit: number): UsageLine => ({
    key,
    label,
    used: u[key],
    limit,
    percent: Math.floor((u[key] / limit) * 100),
  });
  return [
    line("d1RowsWritten", "Database rows written", FREE_TIER.d1RowsWrittenPerDay),
    line("d1RowsRead", "Database rows read", FREE_TIER.d1RowsReadPerDay),
    line("workersRequests", "Worker requests", FREE_TIER.workersRequestsPerDay),
  ];
}

/** The highest warning threshold reached (70 or 90), or null. */
export function usageWarning(lines: readonly UsageLine[]): 70 | 90 | null {
  const worst = Math.max(...lines.map((l) => l.percent));
  if (worst >= 90) return 90;
  if (worst >= 70) return 70;
  return null;
}
