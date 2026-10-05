import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { TrafficRange } from "@soc/shared";
import { api } from "./api.ts";
import { sessionKey } from "./session.ts";

export type UptimeStatus = "up" | "down" | "degraded";
export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";
export type Grade = "A" | "B" | "C" | "D" | "F";

export interface UptimeReport {
  state: {
    status: UptimeStatus;
    since: number;
    lastLatencyMs: number | null;
    tlsExpiresAt: number | null;
  } | null;
  availability: number | null;
  changes: { ts: number; status: UptimeStatus; latencyMs: number | null; reason: string | null }[];
  /** Null where response-time history isn't kept (local runs). */
  series: { t: number; ms: number | null; checks: number; down: number }[] | null;
}

export interface Finding {
  id: string;
  severity: FindingSeverity;
  title: string;
  detail: string;
  fix: string;
}

export interface ScanReport {
  latest: { ts: number; score: number; grade: Grade; findings: Finding[] } | null;
  history: { ts: number; score: number; grade: Grade }[];
  pending: boolean;
}

export interface ReportDay {
  day: string;
  siteId: string;
  domain: string;
  pageviews: number;
  visitors: number;
  botRequests: number;
  attackEvents: number;
}

export interface Report {
  from: string;
  to: string;
  days: ReportDay[];
  incidents: { siteId: string; severity: string; n: number }[];
  sites: { id: string; domain: string }[];
}

export interface UsageLine {
  key: string;
  label: string;
  used: number;
  limit: number;
  percent: number;
}

export interface UsageReport {
  day: string;
  configured: boolean;
  lines: UsageLine[];
  warning: 70 | 90 | null;
  budgetGuard: string | null;
}

const site = (orgId: string, siteId: string) => `/orgs/${orgId}/sites/${siteId}`;

export function useUptime(orgId: string, siteId: string, range: TrafficRange) {
  return useQuery({
    queryKey: ["uptime", orgId, siteId, range],
    queryFn: () => api<UptimeReport>(`${site(orgId, siteId)}/uptime?range=${range}`),
    refetchInterval: 60_000,
  });
}

export function useScans(orgId: string, siteId: string) {
  const query = useQuery({
    queryKey: ["scans", orgId, siteId],
    queryFn: () => api<ScanReport>(`${site(orgId, siteId)}/scans`),
    // While a scan is on its way, look every 10 seconds.
    refetchInterval: (q) => (q.state.data?.pending ? 10_000 : false),
  });
  return query;
}

export function useScanNow(orgId: string, siteId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api(`${site(orgId, siteId)}/scans`, { body: {} }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["scans", orgId, siteId] }),
  });
}

export function useReport(orgId: string, from: string, to: string) {
  return useQuery({
    queryKey: ["report", orgId, from, to],
    queryFn: () => api<Report>(`/orgs/${orgId}/reports?from=${from}&to=${to}`),
  });
}

export const reportCsvUrl = (orgId: string, from: string, to: string) =>
  `/api/orgs/${orgId}/reports?from=${from}&to=${to}&format=csv`;

export function useWorkspace(orgId: string) {
  return useQuery({
    queryKey: ["workspace", orgId],
    queryFn: () =>
      api<{ org: { id: string; name: string; role: string; weeklyReport: boolean } }>(
        `/orgs/${orgId}`,
      ).then((r) => r.org),
  });
}

export function useWorkspaceActions(orgId: string) {
  const qc = useQueryClient();
  return {
    update: useMutation({
      mutationFn: (v: { name?: string; weeklyReport?: boolean }) =>
        api<{ org: { name: string; weeklyReport: boolean } }>(`/orgs/${orgId}`, {
          method: "PATCH",
          body: v,
        }),
      onSuccess: () =>
        Promise.all([
          qc.invalidateQueries({ queryKey: ["workspace", orgId] }),
          qc.invalidateQueries({ queryKey: sessionKey }),
        ]),
    }),
    remove: useMutation({
      mutationFn: (confirm: string) =>
        api(`/orgs/${orgId}`, { method: "DELETE", body: { confirm } }),
    }),
  };
}

export function useDeleteAccount() {
  return useMutation({
    mutationFn: () => api("/account", { method: "DELETE", body: { confirm: "delete my account" } }),
  });
}

export function useUsage() {
  return useQuery({
    queryKey: ["usage"],
    queryFn: () => api<UsageReport>("/admin/usage"),
    retry: false,
  });
}

/** Days from today, as YYYY-MM-DD in UTC. */
export function daysAgo(n: number, now = Date.now()): string {
  return new Date(now - n * 86_400_000).toISOString().slice(0, 10);
}

/** Whole days until a time, rounded down; negative once past. */
export function daysUntil(t: number, now = Date.now()): number {
  return Math.floor((t - now) / 86_400_000);
}

export const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};
