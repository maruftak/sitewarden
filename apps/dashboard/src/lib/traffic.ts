import { useQuery } from "@tanstack/react-query";
import type {
  LiveRow,
  SeriesPoint,
  SourceSeen,
  TopRow,
  TrafficAudience,
  TrafficDimension,
  TrafficRange,
  TrafficSummary,
} from "@soc/shared";
import { api } from "./api.ts";

export interface Overview {
  range: TrafficRange;
  from: number;
  to: number;
  bucketMs: number;
  summary: TrafficSummary;
  series: SeriesPoint[];
  lastEventAt: number | null;
}

export interface TrafficStatus {
  lastEventAt: number | null;
  /** When each connection was last heard from. */
  sources: SourceSeen[];
}

/** Live views refresh every 10 seconds while the tab is visible (SPEC §10). */
export const LIVE_POLL_MS = 10_000;

const base = (orgId: string, siteId: string) => `/orgs/${orgId}/sites/${siteId}/traffic`;

export const trafficApi = {
  overview: (orgId: string, siteId: string, range: TrafficRange) =>
    api<Overview>(`${base(orgId, siteId)}/overview?range=${range}`),
  breakdown: (
    orgId: string,
    siteId: string,
    range: TrafficRange,
    dim: TrafficDimension,
    audience: TrafficAudience = "all",
    limit = 10,
  ) =>
    api<{ rows: TopRow[] }>(
      `${base(orgId, siteId)}/breakdown?range=${range}&dim=${dim}&audience=${audience}&limit=${limit}`,
    ).then((r) => r.rows),
  live: (orgId: string, siteId: string) =>
    api<{ rows: LiveRow[] }>(`${base(orgId, siteId)}/live?limit=100`).then((r) => r.rows),
  status: (orgId: string, siteId: string) => api<TrafficStatus>(`${base(orgId, siteId)}/status`),
};

export function useOverview(orgId: string, siteId: string, range: TrafficRange, enabled = true) {
  return useQuery({
    queryKey: ["traffic", orgId, siteId, "overview", range],
    queryFn: () => trafficApi.overview(orgId, siteId, range),
    enabled,
    staleTime: 30_000,
  });
}

export function useBreakdown(
  orgId: string,
  siteId: string,
  range: TrafficRange,
  dim: TrafficDimension,
  audience: TrafficAudience = "all",
  limit = 10,
) {
  return useQuery({
    queryKey: ["traffic", orgId, siteId, "breakdown", range, dim, audience, limit],
    queryFn: () => trafficApi.breakdown(orgId, siteId, range, dim, audience, limit),
    staleTime: 30_000,
  });
}

export function useLive(orgId: string, siteId: string) {
  return useQuery({
    queryKey: ["traffic", orgId, siteId, "live"],
    queryFn: () => trafficApi.live(orgId, siteId),
    refetchInterval: LIVE_POLL_MS,
  });
}

/** Polls only while we're waiting: for a site's first event, or for one connection's. */
export function useTrafficStatus(
  orgId: string,
  siteId: string,
  { enabled = true, waitFor }: { enabled?: boolean; waitFor?: string } = {},
) {
  return useQuery({
    queryKey: ["traffic", orgId, siteId, "status"],
    queryFn: () => trafficApi.status(orgId, siteId),
    enabled,
    refetchInterval: (q) => {
      const seen = q.state.data?.sources ?? [];
      const arrived = waitFor ? seen.some((s) => s.source === waitFor) : seen.length > 0;
      return arrived ? false : LIVE_POLL_MS;
    },
  });
}

/** Every bucket in the window, zero-filled, so gaps read as "no traffic", not missing data. */
export function fillSeries(
  series: SeriesPoint[],
  from: number,
  to: number,
  bucketMs: number,
): SeriesPoint[] {
  const byT = new Map(series.map((p) => [p.t, p]));
  const out: SeriesPoint[] = [];
  for (let t = from; t < to; t += bucketMs) {
    out.push(byT.get(t) ?? { t, pageviews: 0, requests: 0, bots: 0, attacks: 0 });
  }
  return out;
}
