import {
  AI_CRAWLERS,
  CRAWLER_DOMAINS,
  AUTOMATION,
  MONITORING,
  SCANNERS,
  SEARCH_ENGINES,
  SEO_TOOLS,
} from "./data/bots.ts";
import { HOSTING_ASNS } from "./data/hosting-asns.ts";

/**
 * Bot classes (SPEC §9.1). Search engines are "claimed" until reverse/forward
 * DNS verification lands; a claim that fails verification becomes a fake bot.
 */
export const BOT_CLASSES = [
  "human",
  /** Claimed a search-engine user agent and passed reverse/forward DNS. */
  "search_engine",
  "search_engine_claimed",
  /** Claimed a search-engine user agent but DNS says otherwise (BOT-002). */
  "fake_bot",
  "ai_crawler",
  "seo_tool",
  "monitoring",
  "scanner",
  "automation",
] as const;
export type BotClass = (typeof BOT_CLASSES)[number];

export interface BotSignals {
  userAgent: string | null | undefined;
  asn?: number | null;
  /** navigator.webdriver from the snippet. */
  webdriver?: boolean;
  /** Snippet-only: the browser ran JavaScript and reported a screen. */
  ranJs?: boolean;
  screenWidth?: number;
  screenHeight?: number;
}

const matchAny = (ua: string, list: readonly string[]) => list.some((s) => ua.includes(s));

const NAMED: readonly (readonly string[])[] = [
  SCANNERS,
  AI_CRAWLERS,
  SEARCH_ENGINES,
  SEO_TOOLS,
  MONITORING,
];
const GENERIC = new Set(["bot", "crawler", "spider"]);

/**
 * The tool or crawler named in the user agent, in its original case
 * ("Googlebot", "GPTBot", "sqlmap"), or "" for browsers and unnamed bots.
 */
export function botName(userAgent: string | null | undefined): string {
  const original = userAgent ?? "";
  const ua = original.toLowerCase();
  for (const list of [...NAMED, AUTOMATION]) {
    for (const sig of list) {
      if (GENERIC.has(sig)) continue;
      const at = ua.indexOf(sig);
      if (at >= 0) return original.slice(at, at + sig.length).replace(/\/$/, "");
    }
  }
  return "";
}

export function isHostingAsn(asn: number | null | undefined): boolean {
  return asn !== null && asn !== undefined && HOSTING_ASNS.has(asn);
}

/** Order matters: specific, named crawlers before generic automation words. */
export function classifyBot(s: BotSignals): BotClass {
  const ua = (s.userAgent ?? "").toLowerCase();
  if (!ua.trim()) return "automation";
  if (matchAny(ua, SCANNERS)) return "scanner";
  if (matchAny(ua, AI_CRAWLERS)) return "ai_crawler";
  if (matchAny(ua, SEARCH_ENGINES)) return "search_engine_claimed";
  if (matchAny(ua, SEO_TOOLS)) return "seo_tool";
  if (matchAny(ua, MONITORING)) return "monitoring";
  if (matchAny(ua, AUTOMATION)) return "automation";
  if (s.webdriver) return "automation";
  if (s.ranJs && (s.screenWidth === 0 || s.screenHeight === 0)) return "automation";
  if (!ua.startsWith("mozilla/")) return "automation";
  if (isHostingAsn(s.asn)) return "automation";
  return "human";
}

export type DeviceClass = "mobile" | "tablet" | "desktop" | "unknown";

export function deviceClass(userAgent: string | null | undefined): DeviceClass {
  const ua = (userAgent ?? "").toLowerCase();
  // Devices describe browsers; libraries and tools have none.
  if (!ua.startsWith("mozilla/")) return "unknown";
  if (/ipad|tablet|kindle|silk|(android(?!.*mobile))/.test(ua)) return "tablet";
  if (/mobi|iphone|ipod|android|windows phone/.test(ua)) return "mobile";
  return "desktop";
}

/** Reverse-DNS suffixes for the search engine named in the user agent, if it has any. */
export function crawlerDomains(userAgent: string | null | undefined): readonly string[] {
  const ua = (userAgent ?? "").toLowerCase();
  for (const [sig, domains] of Object.entries(CRAWLER_DOMAINS))
    if (ua.includes(sig)) return domains;
  return [];
}

/** True when `host` is one of `domains` or a subdomain of one. */
export function hostInDomains(host: string, domains: readonly string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return domains.some((d) => h === d || h.endsWith(`.${d}`));
}
