import {
  AI_CRAWLERS,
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
  "search_engine_claimed",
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
