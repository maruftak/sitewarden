/**
 * Analytics Engine "traffic" data points (SPEC §7, ADR 0008). Every point is
 * indexed by the site id of the authenticated key, never by caller input, so
 * scoped queries (`WHERE index1 = siteId`) see only that site.
 *
 * blob1 source  blob2 kind  blob3 path  blob4 country  blob5 asn
 * blob6 bot     blob7 device  blob8 status class  blob9 visitor hash
 * blob10 referrer host  blob11 method
 * double1 count  double2 duration ms  double3 bytes  double4 status
 */
import { classifyBot, deviceClass, type BotClass } from "@soc/detections";
import { truncateUtf8, type CollectPayload, type ServerEvent } from "@soc/shared";

export interface TrafficPoint {
  indexes: [string];
  blobs: string[];
  doubles: number[];
}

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

export function collectPoint(
  siteId: string,
  siteDomain: string,
  p: CollectPayload,
  ctx: { userAgent: string; geo: Geo; visitorHash: string },
): { point: TrafficPoint; bot: BotClass } {
  const bot = classifyBot({
    userAgent: ctx.userAgent,
    asn: ctx.geo.asn,
    webdriver: p.wd,
    ranJs: true,
    screenWidth: p.sw,
    screenHeight: p.sh,
  });
  return {
    bot,
    point: {
      indexes: [siteId],
      blobs: [
        "snippet",
        "pageview",
        pathOnly(p.p),
        ctx.geo.country,
        ctx.geo.asn === null ? "" : String(ctx.geo.asn),
        bot,
        deviceClass(ctx.userAgent),
        "",
        ctx.visitorHash,
        referrerHost(p.r, siteDomain),
        "GET",
      ],
      doubles: [1, 0, 0, 0],
    },
  };
}

export function eventPoint(siteId: string, e: ServerEvent, source: "sdk"): TrafficPoint {
  const asn = e.asn ?? null;
  return {
    indexes: [siteId],
    blobs: [
      source,
      e.type,
      pathOnly(e.path),
      e.country ?? "",
      asn === null ? "" : String(asn),
      classifyBot({ userAgent: e.ua, asn }),
      deviceClass(e.ua),
      statusClass(e.status),
      "",
      "",
      truncateUtf8((e.method ?? "").toUpperCase(), 16),
    ],
    doubles: [1, e.durationMs ?? 0, e.bytes ?? 0, e.status ?? 0],
  };
}
