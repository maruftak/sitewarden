import { sendMail as send, type Mail, type MailConfig } from "@soc/notify";
import type { Config } from "../env.ts";

export type { Mail } from "@soc/notify";

export function mailConfig(config: Config): MailConfig {
  return {
    transport: config.EMAIL_TRANSPORT,
    from: config.EMAIL_FROM,
    resendApiKey: config.RESEND_API_KEY,
    sinkUrl: config.MAIL_SINK_URL,
  };
}

/** Plain-text only: no HTML templating means no injection surface in mail. */
export function sendMail(config: Config, mail: Mail): Promise<void> {
  return send(mailConfig(config), mail);
}
