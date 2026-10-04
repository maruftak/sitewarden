/**
 * Alert text (SPEC §11). Plain text everywhere: no HTML email, Telegram sent
 * without a parse mode, Slack and Discord escaped so nothing in a title can
 * become a link or a mention. Only template text goes out, never raw payloads.
 */
export type AlertSeverity = "low" | "medium" | "high" | "critical";

export interface Alert {
  kind: "new" | "escalated" | "test" | "verify";
  title: string;
  severity: AlertSeverity;
  riskScore?: number;
  summary: string;
  site: string;
  url: string;
  possibleSuccess?: boolean;
  actions?: string[];
  /** Verification code (kind "verify"). */
  code?: string;
  /** Appended when the hourly cap is reached. */
  heldBack?: boolean;
}

const SEV = { low: "Low", medium: "Medium", high: "High", critical: "Critical" } as const;

export function subject(a: Alert): string {
  if (a.kind === "verify") return `Your verification code: ${a.code ?? ""}`;
  if (a.kind === "test") return "Test alert: this channel works";
  const prefix = a.kind === "escalated" ? "Now " : "";
  return `[${prefix}${SEV[a.severity]}] ${a.title}`.slice(0, 200);
}

export function plainText(a: Alert): string {
  if (a.kind === "verify") {
    return [
      `Your code is ${a.code ?? ""}.`,
      "",
      "Enter it in the dashboard to start getting security alerts here. It expires in 30 minutes.",
    ].join("\n");
  }
  if (a.kind === "test") {
    return [
      "This is a test alert. Real alerts look like this, with what happened and what to do.",
      "",
      a.url,
    ].join("\n");
  }
  const lines = [
    `${a.site}: ${a.title}`,
    "",
    a.summary,
    a.possibleSuccess ? "\nThis may have worked. Act on it now." : "",
    a.actions?.length ? `\nWhat to do:\n${a.actions.map((x) => `- ${x}`).join("\n")}` : "",
    "",
    `Details: ${a.url}`,
    a.heldBack
      ? "\nMore alerts are being held back for an hour so this channel isn't flooded; see the dashboard."
      : "",
  ];
  return lines
    .filter((l) => l !== "")
    .join("\n")
    .replace(/\n{3,}/g, "\n\n");
}

const slackEscape = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const discordEscape = (s: string) => s.replace(/([\\`*_~|>#[\]()@<:-])/g, "\\$1");

export function slackBody(a: Alert): string {
  return JSON.stringify({
    text: slackEscape(`${subject(a)}\n${plainText(a)}`),
    unfurl_links: false,
    unfurl_media: false,
  });
}

export function discordBody(a: Alert): string {
  return JSON.stringify({
    content: discordEscape(`${subject(a)}\n${plainText(a)}`).slice(0, 2000),
    allowed_mentions: { parse: [] },
  });
}

export function telegramBody(chatId: string, a: Alert): string {
  return JSON.stringify({
    chat_id: chatId,
    text: `${subject(a)}\n\n${plainText(a)}`.slice(0, 4000),
    disable_web_page_preview: true,
  });
}

/** Developers' webhook: structured JSON, HMAC-signed by the sender. */
export function webhookBody(a: Alert, now: number): string {
  return JSON.stringify({
    type:
      a.kind === "verify"
        ? "channel.verify"
        : a.kind === "test"
          ? "channel.test"
          : `incident.${a.kind}`,
    sentAt: new Date(now).toISOString(),
    site: a.site,
    incident:
      a.kind === "verify" || a.kind === "test"
        ? undefined
        : {
            title: a.title,
            severity: a.severity,
            riskScore: a.riskScore,
            summary: a.summary,
            possibleSuccess: a.possibleSuccess ?? false,
            actions: a.actions ?? [],
            url: a.url,
          },
    code: a.code,
  });
}
