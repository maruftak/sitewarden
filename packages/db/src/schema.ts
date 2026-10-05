/**
 * D1 schema (SPEC §7). Every tenant table carries org_id; every site-level
 * table also carries site_id, indexed together. Each extra index costs a row
 * write per insert against the 100K/day free limit (SPEC §4), so indexes are
 * kept to what queries need.
 *
 * Better Auth tables (users, sessions, accounts, verifications) are generated
 * by Better Auth in M1.
 *
 * Timestamps are integer milliseconds since epoch (UTC).
 */
import { sql } from "drizzle-orm";
import {
  index,
  integer,
  primaryKey,
  sqliteTable,
  text,
  uniqueIndex,
} from "drizzle-orm/sqlite-core";
import { INCIDENT_STATUSES, ROLES, SEVERITIES } from "@soc/shared";

export * from "./auth-schema.ts";
export { devTraffic } from "./dev-traffic.ts";

const id = () => text("id").primaryKey();
const orgId = () => text("org_id").notNull();
const siteId = () => text("site_id").notNull();
const ts = (name: string) => integer(name).notNull();
const json = <T>(name: string) => text(name, { mode: "json" }).$type<T>();
const createdAt = () =>
  integer("created_at")
    .notNull()
    .default(sql`(unixepoch('subsec') * 1000)`);

export const organizations = sqliteTable("organizations", {
  id: id(),
  name: text("name").notNull(),
  plan: text("plan", { enum: ["free"] })
    .notNull()
    .default("free"),
  /** Monday summary to owners and admins (SPEC §11). */
  weeklyReport: integer("weekly_report", { mode: "boolean" }).notNull().default(true),
  /** Set when an owner deletes the workspace; the jobs Worker purges its data in chunks. */
  deletedAt: integer("deleted_at"),
  createdAt: createdAt(),
});

export const memberships = sqliteTable(
  "memberships",
  {
    orgId: orgId(),
    userId: text("user_id").notNull(),
    role: text("role", { enum: ROLES }).notNull(),
    createdAt: createdAt(),
  },
  (t) => [primaryKey({ columns: [t.orgId, t.userId] }), index("memberships_user").on(t.userId)],
);

export const sites = sqliteTable(
  "sites",
  {
    id: id(),
    orgId: orgId(),
    domainAscii: text("domain_ascii").notNull(),
    domainDisplay: text("domain_display").notNull(),
    publicKey: text("public_key").notNull(),
    /** SHA-256 of the sk_live_ key. The key itself is shown once and never stored. */
    secretKeyHash: text("secret_key_hash").notNull(),
    verifyToken: text("verify_token").notNull(),
    verifiedAt: integer("verified_at"),
    verifyMethod: text("verify_method", { enum: ["dns", "meta", "file"] }),
    /** Last weekly re-verification attempt (SPEC §6). */
    verifyCheckedAt: integer("verify_checked_at"),
    /** Consecutive failed re-verifications; verification is lost at 2 (SPEC §6). */
    verifyFailures: integer("verify_failures").notNull().default(0),
    /** "Scan now" from the dashboard; the jobs Worker picks it up within minutes. */
    scanRequestedAt: integer("scan_requested_at"),
    methods: json<string[]>("methods")
      .notNull()
      .default(sql`'[]'`),
    timezone: text("timezone").notNull().default("UTC"),
    settings: json<Record<string, unknown>>("settings")
      .notNull()
      .default(sql`'{}'`),
    createdAt: createdAt(),
  },
  (t) => [
    uniqueIndex("sites_org_domain").on(t.orgId, t.domainAscii),
    uniqueIndex("sites_public_key").on(t.publicKey),
  ],
);

export const securityEvents = sqliteTable(
  "security_events",
  {
    /** UUIDv7; unique, but not the primary key (see below). */
    id: text("id").notNull(),
    orgId: orgId(),
    siteId: siteId(),
    ts: ts("ts"),
    source: text("source", {
      enum: ["snippet", "edge", "sdk", "wordpress", "logs"],
    }).notNull(),
    type: text("type").notNull(),
    severity: text("severity", { enum: SEVERITIES }).notNull(),
    ip: text("ip"),
    country: text("country"),
    asn: integer("asn"),
    asnOrg: text("asn_org"),
    userAgent: text("user_agent"),
    method: text("method"),
    path: text("path"),
    queryRedacted: text("query_redacted"),
    status: integer("status"),
    identifierHash: text("identifier_hash"),
    identifierHint: text("identifier_hint"),
    ruleIds: json<string[]>("rule_ids")
      .notNull()
      .default(sql`'[]'`),
    incidentId: text("incident_id"),
    /** Max 4 KB, enforced at ingest (INGEST_LIMITS.rawEventMaxBytes). */
    raw: text("raw"),
  },
  /**
   * WITHOUT ROWID, keyed (org, site, ts, id): the table is its own index, so
   * an insert and a retention delete each cost one written row instead of
   * three (D1 counts index rows; ADR 0010). Migration 0004 adds WITHOUT ROWID,
   * which Drizzle can't express.
   */
  (t) => [primaryKey({ columns: [t.orgId, t.siteId, t.ts, t.id] })],
);

export const incidents = sqliteTable(
  "incidents",
  {
    id: id(),
    orgId: orgId(),
    siteId: siteId(),
    status: text("status", { enum: INCIDENT_STATUSES }).notNull().default("open"),
    severity: text("severity", { enum: SEVERITIES }).notNull(),
    riskScore: integer("risk_score").notNull(),
    title: text("title").notNull(),
    attackerKey: text("attacker_key").notNull(),
    firstSeen: ts("first_seen"),
    lastSeen: ts("last_seen"),
    eventCount: integer("event_count").notNull().default(0),
    techniques: json<string[]>("techniques")
      .notNull()
      .default(sql`'[]'`),
    summarySimple: text("summary_simple").notNull(),
    summaryExpert: text("summary_expert").notNull(),
    aiSummary: text("ai_summary"),
    actions: json<string[]>("actions")
      .notNull()
      .default(sql`'[]'`),
    /** Detector state (rule counts, facts, network) so an open incident survives a restart. */
    snapshot: json<Record<string, unknown>>("snapshot")
      .notNull()
      .default(sql`'{}'`),
  },
  (t) => [index("incidents_scope_last_seen").on(t.orgId, t.siteId, t.lastSeen)],
);

export const notificationChannels = sqliteTable(
  "notification_channels",
  {
    id: id(),
    orgId: orgId(),
    type: text("type", {
      enum: ["email", "telegram", "discord", "slack", "webhook"],
    }).notNull(),
    /** Shown in the dashboard ("Ops email", "#alerts"). */
    name: text("name").notNull().default(""),
    /**
     * AES-GCM ciphertext; key in a Worker secret; the org and channel ids are
     * authenticated data, so a ciphertext only decrypts in its own row (SPEC §7).
     */
    configEncrypted: text("config_encrypted").notNull(),
    /** Instant alerts at or above this severity; medium below it goes to the daily digest (SPEC §11). */
    minSeverity: text("min_severity", { enum: SEVERITIES }).notNull().default("high"),
    digest: integer("digest", { mode: "boolean" }).notNull().default(true),
    /** Quiet hours in minutes after local midnight; critical still goes through. */
    quietStart: integer("quiet_start"),
    quietEnd: integer("quiet_end"),
    timezone: text("timezone").notNull().default("UTC"),
    enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
    /** SHA-256 of the pending verification code, and its expiry. */
    verifyCodeHash: text("verify_code_hash"),
    verifyExpiresAt: integer("verify_expires_at"),
    verifiedAt: integer("verified_at"),
    createdAt: createdAt(),
  },
  (t) => [index("notification_channels_org").on(t.orgId)],
);

/** Member invitations (SPEC §10 Settings: team). The token is shown once by email and stored hashed. */
export const invitations = sqliteTable(
  "invitations",
  {
    id: id(),
    orgId: orgId(),
    email: text("email").notNull(),
    role: text("role", { enum: ROLES }).notNull(),
    tokenHash: text("token_hash").notNull(),
    invitedBy: text("invited_by").notNull(),
    expiresAt: ts("expires_at"),
    acceptedAt: integer("accepted_at"),
    createdAt: createdAt(),
  },
  (t) => [index("invitations_org").on(t.orgId), uniqueIndex("invitations_token").on(t.tokenHash)],
);

export const notifications = sqliteTable(
  "notifications",
  {
    id: id(),
    orgId: orgId(),
    incidentId: text("incident_id").notNull(),
    channelId: text("channel_id").notNull(),
    sentAt: ts("sent_at"),
    /** queued: waiting for the daily digest; suppressed: quiet hours or the hourly cap. */
    status: text("status", { enum: ["sent", "failed", "suppressed", "queued"] }).notNull(),
  },
  (t) => [index("notifications_org_incident").on(t.orgId, t.incidentId)],
);

export const ruleOverrides = sqliteTable(
  "rule_overrides",
  {
    orgId: orgId(),
    siteId: siteId(),
    ruleId: text("rule_id").notNull(),
    enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
    params: json<Record<string, unknown>>("params")
      .notNull()
      .default(sql`'{}'`),
  },
  (t) => [primaryKey({ columns: [t.orgId, t.siteId, t.ruleId] })],
);

export const lists = sqliteTable(
  "lists",
  {
    id: id(),
    orgId: orgId(),
    siteId: siteId(),
    kind: text("kind", { enum: ["allow", "block"] }).notNull(),
    match: text("match", {
      enum: ["ip", "cidr", "asn", "country", "user_agent"],
    }).notNull(),
    value: text("value").notNull(),
    reason: text("reason"),
    expiresAt: integer("expires_at"),
    createdAt: createdAt(),
  },
  (t) => [index("lists_scope").on(t.orgId, t.siteId, t.kind)],
);

/** SPEC lists no org_id here; added so isolation rule 1 holds for every tenant table. */
export const uptimeState = sqliteTable(
  "uptime_state",
  {
    orgId: orgId(),
    siteId: siteId(),
    status: text("status", { enum: ["up", "down", "degraded"] }).notNull(),
    since: ts("since"),
    lastLatencyMs: integer("last_latency_ms"),
    tlsExpiresAt: integer("tls_expires_at"),
  },
  (t) => [primaryKey({ columns: [t.orgId, t.siteId] })],
);

/** Up/down changes per site, for the downtime log. Individual checks go to Analytics Engine. */
export const uptimeChanges = sqliteTable(
  "uptime_changes",
  {
    id: id(),
    orgId: orgId(),
    siteId: siteId(),
    ts: ts("ts"),
    status: text("status", { enum: ["up", "down", "degraded"] }).notNull(),
    latencyMs: integer("latency_ms"),
    reason: text("reason"),
  },
  (t) => [index("uptime_changes_scope_ts").on(t.orgId, t.siteId, t.ts)],
);

export const scanResults = sqliteTable(
  "scan_results",
  {
    id: id(),
    orgId: orgId(),
    siteId: siteId(),
    ts: ts("ts"),
    kind: text("kind", { enum: ["headers", "tls", "exposed_files", "email", "full"] }).notNull(),
    score: integer("score").notNull(),
    findings: json<unknown[]>("findings")
      .notNull()
      .default(sql`'[]'`),
  },
  (t) => [index("scan_results_scope_ts").on(t.orgId, t.siteId, t.ts)],
);

export const rollupsHourly = sqliteTable(
  "rollups_hourly",
  {
    orgId: orgId(),
    siteId: siteId(),
    hour: ts("hour"),
    pageviews: integer("pageviews").notNull().default(0),
    visitors: integer("visitors").notNull().default(0),
    botRequests: integer("bot_requests").notNull().default(0),
    attackEvents: integer("attack_events").notNull().default(0),
    topCountries: json<[string, number][]>("top_countries")
      .notNull()
      .default(sql`'[]'`),
    topPaths: json<[string, number][]>("top_paths")
      .notNull()
      .default(sql`'[]'`),
  },
  (t) => [primaryKey({ columns: [t.orgId, t.siteId, t.hour] })],
);

export const auditLog = sqliteTable(
  "audit_log",
  {
    id: id(),
    orgId: orgId(),
    actorId: text("actor_id").notNull(),
    action: text("action").notNull(),
    target: text("target"),
    ip: text("ip"),
    ts: ts("ts"),
  },
  (t) => [index("audit_log_org_ts").on(t.orgId, t.ts)],
);

/** Platform-wide threat intel. Holds no tenant identity (SPEC §7, §9.6). */
export const ipReputation = sqliteTable("ip_reputation", {
  ipOrCidr: text("ip_or_cidr").primaryKey(),
  score: integer("score").notNull(),
  categories: json<string[]>("categories")
    .notNull()
    .default(sql`'[]'`),
  lastSeen: ts("last_seen"),
  seenOnSitesCount: integer("seen_on_sites_count").notNull().default(0),
});

/** Tables reachable through db.forOrg(). */
export const ORG_TABLES = {
  memberships,
  sites,
  securityEvents,
  incidents,
  notificationChannels,
  notifications,
  ruleOverrides,
  lists,
  uptimeState,
  uptimeChanges,
  scanResults,
  rollupsHourly,
  auditLog,
  invitations,
} as const;

/** Tables reachable through forOrg().forSite(). */
export const SITE_TABLES = {
  securityEvents,
  incidents,
  ruleOverrides,
  lists,
  uptimeState,
  uptimeChanges,
  scanResults,
  rollupsHourly,
} as const;

/** Tables with no tenant data, reachable through db.platform. */
export const PLATFORM_TABLES = { organizations, ipReputation } as const;
