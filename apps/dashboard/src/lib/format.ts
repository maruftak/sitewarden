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
