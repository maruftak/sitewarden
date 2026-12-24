/**
 * Builds the named traffic fields for one page view or server event
 * (layout: packages/shared/src/traffic.ts, ADR 0008). Nothing personal: no
 * IP, no query string, referrer host only.
 */
import {
  adminPath,
  botName,
  classifyBot,
  deviceClass,
  type BotClass,
  type EventSource,
} from "@soc/detections";
import {
  truncateUtf8,
  type CollectPayload,
  type ServerEvent,
  type TrafficFields,
} from "@soc/shared";

export interface Geo {
  country: string;
  asn: number | null;
}

const PATH_MAX = 256;

/** Path without query or fragment: queries may hold personal data (SPEC §3.4). */
export function pathOnly(pathWithQuery: string | undefined): string {
  const raw = pathWithQuery ?? "";
  const cut = raw.search(/[?#]/);
  return truncateUtf8(cut < 0 ? raw : raw.slice(0, cut), PATH_MAX) || "/";
}

export function statusClass(status: number | undefined): string {
  return status ? `${Math.floor(status / 100)}xx` : "";
}

export function referrerHost(referrer: string | undefined, siteDomain: string): string {
  if (!referrer) return "";
  try {
    const host = new URL(referrer).hostname.toLowerCase();
    return host === siteDomain || host === `www.${siteDomain}` ? "" : truncateUtf8(host, 128);
  } catch {
    return "";
  }
}

export function classifySnippet(p: CollectPayload, userAgent: string, geo: Geo): BotClass {
  return classifyBot({
    userAgent,
    asn: geo.asn,
    webdriver: p.wd,
    ranJs: true,
    screenWidth: p.sw,
    screenHeight: p.sh,
  });
}

export function classifyEvent(e: ServerEvent): BotClass {
  const relayedView = e.type === "pageview";
  return classifyBot({
    userAgent: e.ua,
    asn: e.asn ?? null,
    webdriver: e.webdriver,
    ranJs: relayedView,
    screenWidth: e.screenWidth,
    screenHeight: e.screenHeight,
  });
}

export function collectFields(
  siteDomain: string,
  p: CollectPayload,
  ctx: { userAgent: string; geo: Geo; visitorHash: string; bot: BotClass },
): TrafficFields {
  return {
    source: "snippet",
    kind: "pageview",
    path: pathOnly(p.p),
    country: ctx.geo.country,
    asn: ctx.geo.asn === null ? "" : String(ctx.geo.asn),
    bot: ctx.bot,
    device: deviceClass(ctx.userAgent),
    statusClass: "",
    visitor: ctx.visitorHash,
    referrer: referrerHost(p.r, siteDomain),
    method: "GET",
    botName: botName(ctx.userAgent),
    rules: "",
    count: 1,
    durationMs: 0,
    bytes: 0,
    status: 0,
  };
}

/** Files that make up a page, for connectors that can't tell the media type. */
const ASSET =
  /\.(css|js|mjs|map|json|xml|txt|csv|pdf|zip|gz|png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wav|webmanifest|rss|atom)$/i;

/**
 * Whether a request brought someone a page. Websites without the snippet
 * count their visitors this way; the owner's own admin screens don't count.
 */
export function isPageLoad(e: ServerEvent): boolean {
  if (e.type !== "request" || (e.method ?? "GET").toUpperCase() !== "GET") return false;
  const status = e.status ?? 200;
  if (!(status >= 200 && status < 300) && status !== 304) return false;
  if (e.contentType) {
    if (!/^(text\/html|application\/xhtml\+xml)$/i.test(e.contentType)) return false;
  } else if (ASSET.test(pathOnly(e.path))) return false;
  return adminPath({ path: e.path }) === null;
}

export function eventFields(
  siteDomain: string,
  e: ServerEvent,
  source: EventSource,
  ctx: { bot: BotClass; visitorHash: string },
): TrafficFields {
  return {
    source,
    kind: isPageLoad(e) ? "page" : e.type,
    path: pathOnly(e.path),
    country: e.country ?? "",
    asn: e.asn === undefined ? "" : String(e.asn),
    bot: ctx.bot,
    device: deviceClass(e.ua),
    statusClass: statusClass(e.status),
    visitor: ctx.visitorHash,
    referrer: referrerHost(e.referrer, siteDomain),
    method: truncateUtf8((e.method ?? "").toUpperCase(), 16),
    botName: botName(e.ua),
    rules: "",
    count: e.count ?? 1,
    durationMs: e.durationMs ?? 0,
    bytes: e.bytes ?? 0,
    status: e.status ?? 0,
  };
}
