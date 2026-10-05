/**
 * Free-tier budget simulation (SPEC §4, §16). Projects daily platform usage
 * for a fleet of sites and compares it with Cloudflare free limits. CI fails
 * if the default scenario exceeds BUDGET_TARGET_RATIO of any limit.
 *
 * Every number below is an assumption, named and documented, so it can be
 * argued with and tuned as real traffic arrives (Gate A). See
 * docs/decisions/0004-free-tier-budget.md.
 */
import { BUDGET_TARGET_RATIO, FREE_TIER } from "../packages/shared/src/limits.ts";

export interface SiteTier {
  label: string;
  count: number;
  pageviewsPerDay: number;
}

export interface Scenario {
  name: string;
  tiers: SiteTier[];
  /** Share of sites per connection method (sums to 1). Snippet is on every site. */
  share: { snippetOnly: number; edge: number; sdk: number };
  /** Dynamic (non-asset) origin requests per pageview, including bots and scanners. */
  dynamicRequestsPerPageview: number;
  /** Security-relevant events per edge/SDK site per day, before per-site quota. */
  securityEventsPerServerSite: number;
  /** D1 rows written per security_events insert (1: WITHOUT ROWID, keyed (org, site, ts, id); ADR 0010). */
  d1WritesPerEvent: number;
  /** Retention deletes count as writes too (D1 pricing). Steady state: one delete per stored row. */
  retentionDeletes: boolean;
  incidentsPerServerSitePerDay: number;
  /** DO flushes that touch one incident while it is active. */
  incidentUpdatesPerIncident: number;
  d1WritesPerIncidentUpdate: number;
  /** Background D1 writes: sessions, audit log, notifications, uptime state. */
  d1WritesOther: number;
  dashboardRequestsPerDay: number;
  /** Cron invocations per day across all jobs. */
  cronInvocationsPerDay: number;
  /** Uptime AE points per site per day. */
  uptimePointsPerSite: number;
  /**
   * KV writes per day: visitor salts, the uptime site list (hourly), Tor list,
   * budget flag, report cursors, scan requests and certificate warnings.
   */
  kvWritesPerDay: number;
  mitigations: {
    /** s.js served from Pages static assets (free, unlimited), not the ingest Worker. */
    snippetFromPages: boolean;
    /** Edge connector absorbs snippet beacons on its own origin and forwards them in its batches. */
    edgeAbsorbsBeacons: boolean;
    /** Edge connector buffers in the customer's own Durable Object; flush interval in minutes (0 = per request). */
    edgeFlushMinutes: number;
    /** Share of edge traffic AE points left after pre-aggregation in the connector (1 = none). */
    edgeAggregationRatio: number;
  };
  perSiteEventQuota: number;
}

export interface Metric {
  name: string;
  projected: number;
  limit: number;
  ratio: number;
}

const MINUTES_PER_DAY = 1440;
const SECURITY_SENDS_PER_SITE = 20;
const SDK_MAX_FLUSHES_PER_DAY = 86_400 / 5;

export function simulate(s: Scenario): Metric[] {
  const sites = s.tiers.reduce((n, t) => n + t.count, 0);
  const pageviews = s.tiers.reduce((n, t) => n + t.count * t.pageviewsPerDay, 0);
  const serverShare = s.share.edge + s.share.sdk;
  const serverSites = sites * serverShare;
  const edgeSites = sites * s.share.edge;
  const m = s.mitigations;

  // Snippet beacons that reach the platform ingest Worker.
  const beaconShare = m.edgeAbsorbsBeacons ? 1 - s.share.edge : 1;
  const beacons = pageviews * beaconShare;
  const snippetFetches = m.snippetFromPages ? 0 : pageviews;

  // Edge connector: per request, or one flush per interval while traffic flows.
  const edgeRequests = pageviews * s.share.edge * s.dynamicRequestsPerPageview;
  const edgeSends =
    m.edgeFlushMinutes > 0
      ? edgeSites *
        Math.min(MINUTES_PER_DAY / m.edgeFlushMinutes, edgeRequests / Math.max(edgeSites, 1))
      : edgeRequests;
  // SDK flushes every 5 s or 50 events (SPEC §6). Sparse traffic means roughly one send per request.
  const sdkSites = sites * s.share.sdk;
  const sdkRequests = pageviews * s.share.sdk * s.dynamicRequestsPerPageview;
  const sdkSends = Math.min(sdkRequests, sdkSites * SDK_MAX_FLUSHES_PER_DAY);
  const securitySends = serverSites * SECURITY_SENDS_PER_SITE;

  const workerRequests =
    beacons +
    snippetFetches +
    edgeSends +
    sdkSends +
    securitySends +
    s.dashboardRequestsPerDay +
    s.cronInvocationsPerDay;

  const storedEvents = serverSites * Math.min(s.securityEventsPerServerSite, s.perSiteEventQuota);
  const incidentWrites =
    serverSites *
    s.incidentsPerServerSitePerDay *
    s.incidentUpdatesPerIncident *
    s.d1WritesPerIncidentUpdate;
  const rollupWrites = sites * 24 * 2;
  // Each stored event and incident is deleted again after retention; incidents cost 3 (row, PK index, scope index).
  const retentionWrites = s.retentionDeletes
    ? storedEvents * s.d1WritesPerEvent + serverSites * s.incidentsPerServerSitePerDay * 3
    : 0;
  const d1Writes =
    storedEvents * s.d1WritesPerEvent +
    incidentWrites +
    rollupWrites +
    retentionWrites +
    s.d1WritesOther;

  const aePoints =
    beacons + edgeRequests * m.edgeAggregationRatio + sdkRequests + sites * s.uptimePointsPerSite;

  // Each signed batch goes to the site's monitor once (beacons never do), plus
  // the monitor's flush alarms (at most one a minute while busy) and its
  // reports to the global budget guard (at most every 10 minutes).
  const monitorAlarms = serverSites * Math.min(MINUTES_PER_DAY, s.securityEventsPerServerSite);
  const guardReports = serverSites * (MINUTES_PER_DAY / 10);
  const doRequests = edgeSends + sdkSends + securitySends + monitorAlarms + guardReports;

  const metric = (name: string, projected: number, limit: number): Metric => ({
    name,
    projected: Math.round(projected),
    limit,
    ratio: projected / limit,
  });

  return [
    metric("Worker requests/day", workerRequests, FREE_TIER.workersRequestsPerDay),
    metric("D1 rows written/day", d1Writes, FREE_TIER.d1RowsWrittenPerDay),
    metric("Analytics Engine points/day", aePoints, FREE_TIER.analyticsEngineWritesPerDay),
    metric("Durable Object requests/day", doRequests, FREE_TIER.durableObjectRequestsPerDay),
    metric("KV writes/day", s.kvWritesPerDay, FREE_TIER.kvWritesPerDay),
  ];
}

/** 100 sites, skewed small: most small-business sites see a few hundred views a day. */
export const DEFAULT_SCENARIO: Scenario = {
  name: "100 sites, mitigated (planned design)",
  tiers: [
    { label: "tiny", count: 70, pageviewsPerDay: 100 },
    { label: "small", count: 25, pageviewsPerDay: 500 },
    { label: "medium", count: 5, pageviewsPerDay: 3000 },
  ],
  share: { snippetOnly: 0.6, edge: 0.3, sdk: 0.1 },
  dynamicRequestsPerPageview: 3,
  securityEventsPerServerSite: 200,
  d1WritesPerEvent: 1,
  retentionDeletes: true,
  incidentsPerServerSitePerDay: 10,
  incidentUpdatesPerIncident: 10,
  d1WritesPerIncidentUpdate: 3,
  d1WritesOther: 2000,
  dashboardRequestsPerDay: 3000,
  // Jobs Worker: every minute, plus three hourly triggers (M5, ADR 0012).
  cronInvocationsPerDay: 1440 + 24 * 3,
  // Checks every 5 minutes; one response-time point per 15 minutes.
  uptimePointsPerSite: 96,
  kvWritesPerDay: 150,
  mitigations: {
    snippetFromPages: true,
    edgeAbsorbsBeacons: true,
    edgeFlushMinutes: 5,
    edgeAggregationRatio: 0.4,
  },
  perSiteEventQuota: 2000,
};

/** Same fleet, spec taken literally: s.js from the Worker, per-request edge sends, raw uptime points. */
export const NAIVE_SCENARIO: Scenario = {
  ...DEFAULT_SCENARIO,
  name: "100 sites, no mitigations (spec as written)",
  d1WritesPerEvent: 3,
  uptimePointsPerSite: 288,
  mitigations: {
    snippetFromPages: false,
    edgeAbsorbsBeacons: false,
    edgeFlushMinutes: 0,
    edgeAggregationRatio: 1,
  },
};

export function report(s: Scenario): string {
  const rows = simulate(s).map((r) => {
    const pct = (r.ratio * 100).toFixed(1).padStart(6);
    const flag = r.ratio < BUDGET_TARGET_RATIO ? "ok  " : r.ratio < 1 ? "WARN" : "OVER";
    return `  ${flag} ${r.name.padEnd(30)} ${String(r.projected).padStart(9)} / ${String(r.limit).padEnd(9)} ${pct}%`;
  });
  return [`${s.name}`, ...rows].join("\n");
}

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log(`Target: under ${BUDGET_TARGET_RATIO * 100}% of every free limit\n`);
  console.log(report(DEFAULT_SCENARIO));
  console.log("");
  console.log(report(NAIVE_SCENARIO));
}
