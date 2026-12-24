const dateTime = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "short" });
const utc = new Intl.DateTimeFormat("en-GB", {
  dateStyle: "medium",
  timeStyle: "long",
  timeZone: "UTC",
});

/** Local time for display, UTC for the hover title (SPEC §10). */
export function formatTime(ms: number, timeZone?: string): { text: string; utc: string } {
  const local = timeZone
    ? new Intl.DateTimeFormat("en-GB", {
        dateStyle: "medium",
        timeStyle: "short",
        timeZone,
      }).format(ms)
    : dateTime.format(ms);
  return { text: local, utc: utc.format(ms) };
}

const AUDIT_LABELS: Record<string, string> = {
  "org.create": "Created the organisation",
  "site.create": "Added a site",
  "site.delete": "Removed a site",
  "site.secret.rotate": "Replaced a site's secret key",
  "site.verify.dns": "Verified ownership by DNS",
  "site.verify.meta": "Verified ownership by meta tag",
  "site.verify.file": "Verified ownership by file",
  "site.verify.lost": "Ownership check failed twice; verification removed",
};

export function auditLabel(action: string): string {
  return AUDIT_LABELS[action] ?? action;
}

const whole = new Intl.NumberFormat("en-GB");
const compact = new Intl.NumberFormat("en-GB", { notation: "compact", maximumFractionDigits: 1 });

/** 1,234 below ten thousand, then 12.3K. */
export function formatCount(n: number): string {
  return n < 10_000 ? whole.format(Math.round(n)) : compact.format(n);
}

/** "35 KB": sizes of downloads. */
export function formatBytes(bytes: number): string {
  const kb = bytes / 1000;
  return kb < 1000 ? `${Math.max(1, Math.round(kb))} KB` : `${(kb / 1000).toFixed(1)} MB`;
}

export function formatPercent(part: number, total: number): string {
  if (!total) return "0%";
  const p = (part / total) * 100;
  return `${p > 0 && p < 1 ? "<1" : Math.round(p)}%`;
}

let regions: Intl.DisplayNames | null = null;

/** "GB" -> "United Kingdom"; unknown or empty codes are shown as given. */
export function countryName(code: string): string {
  if (!/^[A-Z]{2}$/.test(code)) return code || "Unknown";
  try {
    regions ??= new Intl.DisplayNames(["en"], { type: "region" });
    return regions.of(code) ?? code;
  } catch {
    return code;
  }
}

/** Flag emoji from a two-letter country code (decorative; always paired with the name). */
export function flag(code: string): string {
  if (!/^[A-Z]{2}$/.test(code)) return "";
  return String.fromCodePoint(...[...code].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

export const BOT_LABELS: Record<string, string> = {
  human: "People",
  search_engine: "Search engines (verified)",
  search_engine_claimed: "Search engines (checking)",
  fake_bot: "Fake search engines",
  ai_crawler: "AI crawlers",
  seo_tool: "SEO tools",
  monitoring: "Uptime monitors and feed readers",
  scanner: "Attack tools and scanners",
  automation: "Other automated traffic",
};

export function botLabel(bot: string): string {
  return BOT_LABELS[bot] ?? bot;
}

export const DEVICE_LABELS: Record<string, string> = {
  desktop: "Desktop",
  mobile: "Phone",
  tablet: "Tablet",
  unknown: "Unknown",
};

/** "2 minutes ago" style text for recent times. */
export function timeAgo(ms: number, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 60) return s <= 5 ? "just now" : `${s} seconds ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} minute${m === 1 ? "" : "s"} ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} hour${h === 1 ? "" : "s"} ago`;
  const d = Math.round(h / 24);
  return `${d} days ago`;
}
