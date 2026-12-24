/**
 * The Analytics Engine "traffic" dataset (SPEC §7, ADR 0008). One named
 * layout shared by the ingest Worker (writes), the API's Analytics Engine
 * queries and the local development mirror, so the three cannot drift.
 */

/** Blob columns, in Analytics Engine order (blob1..blob13). */
export const BLOB_FIELDS = [
  "source",
  "kind",
  "path",
  "country",
  "asn",
  "bot",
  "device",
  "statusClass",
  "visitor",
  "referrer",
  "method",
  "botName",
  "rules",
] as const;
/** Double columns, in order (double1..double4). */
export const DOUBLE_FIELDS = ["count", "durationMs", "bytes", "status"] as const;

export type BlobField = (typeof BLOB_FIELDS)[number];
export type DoubleField = (typeof DOUBLE_FIELDS)[number];
export type TrafficFields = Record<BlobField, string> & Record<DoubleField, number>;

export interface DataPoint {
  indexes: [string];
  blobs: string[];
  doubles: number[];
}

/** Every point is indexed by the authenticated key's site id, never caller input. */
export function toDataPoint(siteId: string, f: TrafficFields): DataPoint {
  return {
    indexes: [siteId],
    blobs: BLOB_FIELDS.map((k) => f[k]),
    doubles: DOUBLE_FIELDS.map((k) => f[k]),
  };
}

export function fromDataPoint(p: DataPoint): TrafficFields {
  const out: Partial<TrafficFields> = {};
  BLOB_FIELDS.forEach((k, i) => (out[k] = p.blobs[i] ?? ""));
  DOUBLE_FIELDS.forEach((k, i) => (out[k] = p.doubles[i] ?? 0));
  return out as TrafficFields;
}

/** Analytics Engine column for a named field (blobN / doubleN). */
export function aeColumn(field: BlobField | DoubleField): string {
  const b = (BLOB_FIELDS as readonly string[]).indexOf(field);
  if (b >= 0) return `blob${b + 1}`;
  return `double${(DOUBLE_FIELDS as readonly string[]).indexOf(field) + 1}`;
}

export const TRAFFIC_RANGES = {
  "24h": { ms: 86_400_000, bucketMs: 3_600_000 },
  "7d": { ms: 7 * 86_400_000, bucketMs: 6 * 3_600_000 },
  "30d": { ms: 30 * 86_400_000, bucketMs: 86_400_000 },
} as const;
export type TrafficRange = keyof typeof TRAFFIC_RANGES;
export const TRAFFIC_RANGE_IDS = Object.keys(TRAFFIC_RANGES) as TrafficRange[];

/** Dimensions a "top N" breakdown may group by. */
export const TRAFFIC_DIMENSIONS = [
  "path",
  "country",
  "referrer",
  "device",
  "asn",
  "bot",
  "botName",
  "source",
  "statusClass",
  "method",
] as const satisfies readonly BlobField[];
export type TrafficDimension = (typeof TRAFFIC_DIMENSIONS)[number];
export type TrafficAudience = "all" | "humans" | "bots";

export interface TrafficSummary {
  /** Page views (snippet, or relayed by the edge connector). */
  pageviews: number;
  /** Distinct daily visitor hashes (approximate under sampling). */
  visitors: number;
  /** Server-side requests (SDK, edge connector). */
  requests: number;
  /** Anything not classified as a person. */
  botRequests: number;
  /** Requests that matched a detection rule. */
  attacks: number;
}

export interface SeriesPoint {
  t: number;
  pageviews: number;
  requests: number;
  bots: number;
  attacks: number;
}

export interface TopRow {
  key: string;
  n: number;
}

export interface LiveRow {
  ts: number;
  source: string;
  kind: string;
  path: string;
  country: string;
  asn: string;
  bot: string;
  botName: string;
  device: string;
  method: string;
  status: number;
  rules: string;
}

export interface SourceSeen {
  source: string;
  ts: number;
}

/** The most recent of a site's connections, or null when nothing has arrived. */
export const latest = (seen: readonly SourceSeen[]): number | null =>
  seen.length ? Math.max(...seen.map((s) => s.ts)) : null;

/** Read side used by the dashboard API. Implemented by Analytics Engine and the dev mirror. */
export interface TrafficStore {
  summary(siteId: string, from: number, to: number): Promise<TrafficSummary>;
  series(siteId: string, from: number, to: number, bucketMs: number): Promise<SeriesPoint[]>;
  top(
    siteId: string,
    from: number,
    to: number,
    dimension: TrafficDimension,
    audience: TrafficAudience,
    limit: number,
  ): Promise<TopRow[]>;
  live(siteId: string, limit: number): Promise<LiveRow[]>;
  /** When each connection (snippet, edge, sdk, wordpress, logs) was last heard from. */
  lastSeen(siteId: string): Promise<SourceSeen[]>;
}
