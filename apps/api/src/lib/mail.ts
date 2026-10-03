import type { Config } from "../env.ts";

export interface Mail {
  to: string;
  subject: string;
  text: string;
}

const RESEND_URL = "https://api.resend.com/emails";
const MAIL_TIMEOUT_MS = 8000;

/**
 * Plain-text only: no HTML templating means no injection surface in mail.
 * "sink" posts to a local test server and is refused when deployed (env.ts).
 */
export async function sendMail(config: Config, mail: Mail): Promise<void> {
  const res =
    config.EMAIL_TRANSPORT === "resend"
      ? await fetch(RESEND_URL, {
          method: "POST",
          headers: {
            authorization: `Bearer ${config.RESEND_API_KEY ?? ""}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            from: config.EMAIL_FROM,
            to: [mail.to],
            subject: mail.subject,
            text: mail.text,
          }),
          signal: AbortSignal.timeout(MAIL_TIMEOUT_MS),
        })
      : await fetch(config.MAIL_SINK_URL ?? "", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ from: config.EMAIL_FROM, ...mail }),
          signal: AbortSignal.timeout(MAIL_TIMEOUT_MS),
        });
  if (!res.ok) throw new Error(`Email delivery failed (${res.status})`);
}
