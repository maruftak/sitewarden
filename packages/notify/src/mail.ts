export interface MailConfig {
  transport: "resend" | "sink";
  from: string;
  resendApiKey?: string;
  sinkUrl?: string;
}

export interface Mail {
  to: string;
  subject: string;
  text: string;
}

const RESEND_URL = "https://api.resend.com/emails";
const MAIL_TIMEOUT_MS = 8000;

/**
 * Plain-text only: no HTML templating means no injection surface in mail.
 * "sink" posts to a local test server and is refused when deployed.
 */
export async function sendMail(config: MailConfig, mail: Mail): Promise<void> {
  const res =
    config.transport === "resend"
      ? await fetch(RESEND_URL, {
          method: "POST",
          headers: {
            authorization: `Bearer ${config.resendApiKey ?? ""}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            from: config.from,
            to: [mail.to],
            subject: mail.subject,
            text: mail.text,
          }),
          signal: AbortSignal.timeout(MAIL_TIMEOUT_MS),
        })
      : await fetch(config.sinkUrl ?? "", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ from: config.from, ...mail }),
          signal: AbortSignal.timeout(MAIL_TIMEOUT_MS),
        });
  if (!res.ok) throw new Error(`Email delivery failed (${res.status})`);
}
