/**
 * Wire formats for the ingest API (SPEC §8). Unknown fields are stripped and
 * long strings truncated rather than rejected, so a chatty client never loses
 * data; bodies, cookies and Authorization headers have no field at all.
 */
import { z } from "zod";
import { INGEST_LIMITS } from "./limits.ts";
import { truncateUtf8 } from "./redact.ts";

const text = (max: number) => z.string().transform((s) => truncateUtf8(s, max));
const optText = (max: number) => text(max).optional();
const int = (min: number, max: number) => z.number().int().min(min).max(max);

export const PUBLIC_KEY_RE = /^pk_live_[0-9a-f]{24}$/;
export const publicKeySchema = z.string().regex(PUBLIC_KEY_RE, "Invalid site key");

/** One page view from the browser snippet. Short keys keep the snippet small. */
export const collectSchema = z.object({
  k: publicKeySchema,
  /** Path including query string. */
  p: text(2048),
  /** Referrer URL. */
  r: optText(512),
  /** Screen width and height. */
  sw: int(0, 20_000).optional(),
  sh: int(0, 20_000).optional(),
  /** navigator.language and the IANA timezone. */
  l: optText(35),
  tz: optText(64),
  /** Headless signals: navigator.webdriver, plugin count. */
  wd: z.boolean().optional(),
  pl: int(0, 1000).optional(),
});
export type CollectPayload = z.infer<typeof collectSchema>;

/** Event types SDKs and plugins may send (SPEC §6 Method 4). */
export const SERVER_EVENT_TYPES = [
  "request",
  /** A snippet page view relayed by the edge connector (ADR 0004 §3). */
  "pageview",
  "auth.login.success",
  "auth.login.failure",
  "auth.logout",
  "auth.password_reset",
  "auth.mfa.failure",
  "account.created",
  "account.role_changed",
  "admin.action",
  "app.error",
] as const;
export type ServerEventType = (typeof SERVER_EVENT_TYPES)[number];

export const serverEventSchema = z.object({
  type: z.enum(SERVER_EVENT_TYPES),
  /** Milliseconds since epoch, as seen by the customer's server. */
  ts: z.number().int().positive(),
  /** The visitor's IP, as seen by the customer's server. */
  ip: text(64),
  method: optText(16),
  path: optText(2048),
  query: optText(4096),
  status: int(100, 599).optional(),
  ua: optText(512),
  durationMs: z.number().min(0).max(600_000).optional(),
  bytes: int(0, 2 ** 40).optional(),
  /** HMAC of the username or email; never the identifier itself (SPEC §6). */
  identifierHash: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .optional(),
  identifierHint: optText(64),
  reason: optText(64),
  country: z
    .string()
    .regex(/^[A-Z]{2}$/)
    .optional(),
  asn: int(0, 2 ** 32 - 1).optional(),
  /** Requests folded into this one by the edge connector's pre-aggregation (ADR 0004 §4). */
  count: int(1, 100_000).optional(),
  /** Time from the first folded request (ts) to the last, so a slow trickle isn't read as a burst. */
  spanMs: int(0, 3_600_000).optional(),
  /** The response's media type ("text/html"): tells a real exposed file from a friendly page. */
  contentType: optText(64),
  /** The path is one of the login pages the connector was configured with. */
  loginPage: z.boolean().optional(),
  /** Page-view fields relayed from the snippet by the edge connector. */
  referrer: optText(512),
  webdriver: z.boolean().optional(),
  screenWidth: int(0, 20_000).optional(),
  screenHeight: int(0, 20_000).optional(),
});
export type ServerEvent = z.infer<typeof serverEventSchema>;

export const eventBatchSchema = z.object({
  events: z.array(serverEventSchema).min(1).max(INGEST_LIMITS.eventsMaxCount),
});
export type EventBatch = z.infer<typeof eventBatchSchema>;
