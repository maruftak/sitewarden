import { newId } from "@soc/shared";
import { SITE_TABLES, type ORG_TABLES } from "../src/schema.ts";

export type OrgTableName = keyof typeof ORG_TABLES;

export interface Fixture {
  /** A valid row without org_id/site_id. */
  row: Record<string, unknown>;
  /** A harmless change used to prove update() stays in scope. */
  patch: Record<string, unknown>;
}

export const isSiteTable = (name: OrgTableName): boolean => name in SITE_TABLES;

/**
 * One fixture per tenant table. The isolation suite asserts this covers every
 * table in ORG_TABLES, so adding a table without a fixture fails CI.
 */
export function fixtureFor(name: OrgTableName): Fixture {
  const now = Date.now();
  const fixtures: Record<OrgTableName, () => Fixture> = {
    memberships: () => ({ row: { userId: newId(), role: "viewer" }, patch: { role: "admin" } }),
    sites: () => ({
      row: {
        id: newId(),
        domainAscii: `${newId().slice(-12)}.example.com`,
        domainDisplay: "example.com",
        publicKey: `pk_live_${newId()}`,
        secretKeyHash: "0".repeat(64),
        verifyToken: newId(),
      },
      patch: { timezone: "Europe/London" },
    }),
    securityEvents: () => ({
      row: { id: newId(), ts: now, source: "edge", type: "request", severity: "low" },
      patch: { severity: "high" },
    }),
    incidents: () => ({
      row: {
        id: newId(),
        severity: "high",
        riskScore: 60,
        title: "Test incident",
        attackerKey: "ip:203.0.113.7",
        firstSeen: now,
        lastSeen: now,
        summarySimple: "s",
        summaryExpert: "e",
      },
      patch: { status: "resolved" },
    }),
    notificationChannels: () => ({
      row: { id: newId(), type: "email", configEncrypted: "x" },
      patch: { verifiedAt: now },
    }),
    notifications: () => ({
      row: { id: newId(), incidentId: newId(), channelId: newId(), sentAt: now, status: "sent" },
      patch: { status: "failed" },
    }),
    ruleOverrides: () => ({ row: { ruleId: "AUTH-001" }, patch: { enabled: false } }),
    lists: () => ({
      row: { id: newId(), kind: "block", match: "ip", value: "203.0.113.7" },
      patch: { reason: "changed" },
    }),
    uptimeState: () => ({ row: { status: "up", since: now }, patch: { status: "down" } }),
    uptimeChanges: () => ({
      row: { id: newId(), ts: now, status: "down", reason: "timeout" },
      patch: { reason: "changed" },
    }),
    scanResults: () => ({
      row: { id: newId(), ts: now, kind: "headers", score: 90 },
      patch: { score: 10 },
    }),
    rollupsHourly: () => ({ row: { hour: now - (now % 3_600_000) }, patch: { pageviews: 999 } }),
    invitations: () => ({
      row: {
        id: newId(),
        email: "invitee@example.com",
        role: "viewer",
        tokenHash: newId(),
        invitedBy: newId(),
        expiresAt: now + 86_400_000,
      },
      patch: { role: "analyst" },
    }),
    auditLog: () => ({
      row: { id: newId(), actorId: newId(), action: "test", ts: now },
      patch: { action: "changed" },
    }),
  };
  return fixtures[name]();
}
