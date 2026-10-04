import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type Membership } from "./api.ts";
import type { Severity } from "./security.ts";

export type Role = Membership["role"];
export type ChannelType = "email" | "telegram" | "discord" | "slack" | "webhook";

export interface Channel {
  id: string;
  type: ChannelType;
  name: string;
  target: string;
  minSeverity: Severity;
  digest: boolean;
  quietStart: number | null;
  quietEnd: number | null;
  timezone: string;
  enabled: boolean;
  verified: boolean;
  createdAt: number;
}

export interface ChannelRouting {
  name?: string;
  minSeverity?: Severity;
  digest?: boolean;
  quietStart?: number | null;
  quietEnd?: number | null;
  timezone?: string;
  enabled?: boolean;
}

export interface Member {
  userId: string;
  email: string;
  role: Role;
  joinedAt: number;
  you: boolean;
}

export interface Invitation {
  id: string;
  email: string;
  role: Role;
  expiresAt: number;
  createdAt: number;
}

export const CHANNEL_LABEL: Record<ChannelType, string> = {
  email: "Email",
  slack: "Slack",
  discord: "Discord",
  telegram: "Telegram",
  webhook: "Webhook",
};

export const ROLE_LABEL: Record<Role, string> = {
  owner: "Owner",
  admin: "Admin",
  analyst: "Analyst",
  viewer: "Viewer",
};

export const ROLE_EXPLAIN: Record<Role, string> = {
  owner: "Everything, including the team, billing and deleting the workspace.",
  admin: "Websites, alerts and protection settings. Can invite analysts and viewers.",
  analyst: "Works incidents: acknowledge, resolve, mark as not an attack.",
  viewer: "Can look at everything, change nothing.",
};

const org = (orgId: string) => `/orgs/${orgId}`;

export function useChannels(orgId: string, enabled = true) {
  return useQuery({
    queryKey: ["channels", orgId],
    queryFn: () => api<{ channels: Channel[]; telegram: boolean }>(`${org(orgId)}/channels`),
    enabled,
  });
}

export function useChannelActions(orgId: string) {
  const qc = useQueryClient();
  const refresh = () => qc.invalidateQueries({ queryKey: ["channels", orgId] });
  const base = `${org(orgId)}/channels`;
  return {
    create: useMutation({
      mutationFn: (v: { type: ChannelType; config: Record<string, string>; name?: string }) =>
        api<{ channel: Channel; webhookSecret?: string }>(base, { body: v }),
      onSuccess: refresh,
    }),
    verify: useMutation({
      mutationFn: (v: { channelId: string; code: string }) =>
        api(`${base}/${v.channelId}/verify`, { body: { code: v.code } }),
      onSuccess: refresh,
    }),
    resend: useMutation({
      mutationFn: (channelId: string) => api(`${base}/${channelId}/resend`, { body: {} }),
    }),
    test: useMutation({
      mutationFn: (channelId: string) => api(`${base}/${channelId}/test`, { body: {} }),
    }),
    update: useMutation({
      mutationFn: (v: { channelId: string; routing: ChannelRouting }) =>
        api(`${base}/${v.channelId}`, { method: "PATCH", body: v.routing }),
      onSuccess: refresh,
    }),
    remove: useMutation({
      mutationFn: (channelId: string) => api(`${base}/${channelId}`, { method: "DELETE" }),
      onSuccess: refresh,
    }),
  };
}

export function useMembers(orgId: string) {
  return useQuery({
    queryKey: ["members", orgId],
    queryFn: () => api<{ members: Member[] }>(`${org(orgId)}/members`).then((r) => r.members),
  });
}

export function useInvitations(orgId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["invitations", orgId],
    queryFn: () =>
      api<{ invitations: Invitation[] }>(`${org(orgId)}/invitations`).then((r) => r.invitations),
    enabled,
  });
}

export function useTeamActions(orgId: string) {
  const qc = useQueryClient();
  const refresh = (...keys: string[]) =>
    Promise.all(keys.map((k) => qc.invalidateQueries({ queryKey: [k, orgId] })));
  return {
    invite: useMutation({
      mutationFn: (v: { email: string; role: Role }) =>
        api(`${org(orgId)}/invitations`, { body: v }),
      onSuccess: () => refresh("invitations"),
    }),
    revoke: useMutation({
      mutationFn: (invitationId: string) =>
        api(`${org(orgId)}/invitations/${invitationId}`, { method: "DELETE" }),
      onSuccess: () => refresh("invitations"),
    }),
    setRole: useMutation({
      mutationFn: (v: { userId: string; role: Role }) =>
        api(`${org(orgId)}/members/${v.userId}`, { method: "PATCH", body: { role: v.role } }),
      onSuccess: () => refresh("members"),
    }),
    remove: useMutation({
      mutationFn: (userId: string) => api(`${org(orgId)}/members/${userId}`, { method: "DELETE" }),
      onSuccess: () => refresh("members"),
    }),
  };
}

/** "22:00" for minutes after midnight, and back. */
export function minutesToTime(m: number | null): string {
  if (m === null) return "";
  return `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
}

export function timeToMinutes(t: string): number | null {
  const match = /^(\d{2}):(\d{2})$/.exec(t);
  if (!match) return null;
  const h = Number(match[1]);
  const m = Number(match[2]);
  return h < 24 && m < 60 ? h * 60 + m : null;
}

/** IANA time zones the browser knows, with UTC first. */
export function timeZones(): string[] {
  try {
    const all = (Intl as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.(
      "timeZone",
    );
    return ["UTC", ...(all ?? []).filter((z) => z !== "UTC")];
  } catch {
    return ["UTC"];
  }
}

const PENDING_INVITE = "pendingInvite";

/** Remembers an invitation across sign-in. Storage can be unavailable; then it's just lost. */
export function rememberInvite(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(PENDING_INVITE, token);
    else sessionStorage.removeItem(PENDING_INVITE);
  } catch {
    // Private mode or blocked storage.
  }
}

export function pendingInvite(): string | null {
  try {
    return sessionStorage.getItem(PENDING_INVITE);
  } catch {
    return null;
  }
}
