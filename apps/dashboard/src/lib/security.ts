import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { TrafficRange } from "@soc/shared";
import { api } from "./api.ts";

export type Severity = "low" | "medium" | "high" | "critical";
export type IncidentStatus = "open" | "acknowledged" | "resolved" | "false_positive";

export interface Incident {
  id: string;
  siteId: string;
  domain?: string;
  status: IncidentStatus;
  severity: Severity;
  riskScore: number;
  title: string;
  attackerKey: string;
  firstSeen: number;
  lastSeen: number;
  eventCount: number;
  techniques: string[];
  summarySimple: string;
  summaryExpert: string;
  aiSummary: string | null;
  actions: string[];
  possibleSuccess: boolean;
}

export interface IncidentEvent {
  id: string;
  ts: number;
  source: string;
  type: string;
  severity: Severity;
  ip: string | null;
  country: string | null;
  asn: number | null;
  userAgent: string | null;
  method: string | null;
  path: string | null;
  query: string | null;
  status: number | null;
  identifierHint: string | null;
  ruleIds: string[];
}

export interface Reputation {
  score: number;
  otherSites: number;
  categories: string[];
}

export interface IncidentDetail {
  incident: Incident;
  events: IncidentEvent[];
  reputation: Reputation | null;
}

export interface AttackerProfile {
  ip: string;
  country: string | null;
  asn: number | null;
  firstSeen: number | null;
  lastSeen: number | null;
  sites: { id: string; domain?: string }[];
  techniques: string[];
  incidents: Incident[];
  events: (IncidentEvent & { siteId: string; domain?: string })[];
  reputation: Reputation | null;
}

export interface LoginReport {
  range: TrafficRange;
  from: number;
  to: number;
  bucketMs: number;
  totals: { success: number; failure: number; mfaFailure: number };
  series: { t: number; success: number; failure: number; mfaFailure: number }[];
  risky: Incident[];
}

export interface ListEntry {
  id: string;
  kind: "allow" | "block";
  match: "ip" | "cidr" | "asn" | "country" | "user_agent";
  value: string;
  reason: string | null;
  expiresAt: number | null;
  createdAt: number;
}

export interface RuleRow {
  id: string;
  name: string;
  kind: string;
  severity: Severity;
  explain: string;
  mitre: string[];
  owasp: string[];
  defaults: Record<string, number>;
  enabled: boolean;
  params: Record<string, number>;
}

const site = (orgId: string, siteId: string) => `/orgs/${orgId}/sites/${siteId}`;

export function useOrgIncidents(orgId: string) {
  return useQuery({
    queryKey: ["incidents", orgId, "org"],
    queryFn: () =>
      api<{ incidents: Incident[] }>(`/orgs/${orgId}/incidents`).then((r) => r.incidents),
    refetchInterval: 30_000,
  });
}

export function useSiteIncidents(
  orgId: string,
  siteId: string,
  status: "active" | "all" = "active",
) {
  return useQuery({
    queryKey: ["incidents", orgId, siteId, status],
    queryFn: () =>
      api<{ incidents: Incident[] }>(`${site(orgId, siteId)}/incidents?status=${status}`).then(
        (r) => r.incidents,
      ),
    refetchInterval: 30_000,
  });
}

export function useIncident(orgId: string, siteId: string, incidentId: string) {
  return useQuery({
    queryKey: ["incident", orgId, siteId, incidentId],
    queryFn: () => api<IncidentDetail>(`${site(orgId, siteId)}/incidents/${incidentId}`),
  });
}

export function useAttacker(orgId: string, ip: string) {
  return useQuery({
    queryKey: ["attacker", orgId, ip],
    queryFn: () => api<AttackerProfile>(`/orgs/${orgId}/attackers/${encodeURIComponent(ip)}`),
  });
}

export function useLogins(orgId: string, siteId: string, range: TrafficRange) {
  return useQuery({
    queryKey: ["logins", orgId, siteId, range],
    queryFn: () => api<LoginReport>(`${site(orgId, siteId)}/logins?range=${range}`),
  });
}

export function useLists(orgId: string, siteId: string) {
  return useQuery({
    queryKey: ["lists", orgId, siteId],
    queryFn: () =>
      api<{ entries: ListEntry[] }>(`${site(orgId, siteId)}/lists`).then((r) => r.entries),
  });
}

export function useRules(orgId: string, siteId: string) {
  return useQuery({
    queryKey: ["rules", orgId, siteId],
    queryFn: () => api<{ rules: RuleRow[] }>(`${site(orgId, siteId)}/rules`).then((r) => r.rules),
  });
}

/** Mutations that refresh what they change. */
export function useSecurityActions(orgId: string, siteId: string) {
  const qc = useQueryClient();
  const refresh = (...keys: string[]) =>
    Promise.all(keys.map((k) => qc.invalidateQueries({ queryKey: [k, orgId] })));
  return {
    setStatus: useMutation({
      mutationFn: (v: { incidentId: string; status: "open" | "acknowledged" | "resolved" }) =>
        api(`${site(orgId, siteId)}/incidents/${v.incidentId}/status`, {
          body: { status: v.status },
        }),
      onSuccess: () => refresh("incidents", "incident"),
    }),
    falsePositive: useMutation({
      mutationFn: (v: { incidentId: string; allowlist: boolean }) =>
        api<{ allowlisted: boolean }>(
          `${site(orgId, siteId)}/incidents/${v.incidentId}/false-positive`,
          {
            body: { allowlist: v.allowlist },
          },
        ),
      onSuccess: () => refresh("incidents", "incident", "lists"),
    }),
    addList: useMutation({
      mutationFn: (
        v: Pick<ListEntry, "kind" | "match" | "value"> & { reason?: string; expires: string },
      ) => api(`${site(orgId, siteId)}/lists`, { body: v }),
      onSuccess: () => refresh("lists"),
    }),
    removeList: useMutation({
      mutationFn: (entryId: string) =>
        api(`${site(orgId, siteId)}/lists/${entryId}`, { method: "DELETE" }),
      onSuccess: () => refresh("lists"),
    }),
    putRule: useMutation({
      mutationFn: (v: { ruleId: string; enabled: boolean; params: Record<string, number> }) =>
        api(`${site(orgId, siteId)}/rules/${v.ruleId}`, {
          method: "PUT",
          body: { enabled: v.enabled, params: v.params },
        }),
      onSuccess: () => refresh("rules"),
    }),
  };
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

export const STATUS_LABEL: Record<IncidentStatus, string> = {
  open: "Open",
  acknowledged: "Looking into it",
  resolved: "Resolved",
  false_positive: "Not an attack",
};

/** Attacker keys that are addresses (not "site" or "account:..."). */
export function isIp(key: string): boolean {
  return /^[0-9a-f:.]+$/i.test(key) && /[.:]/.test(key);
}
