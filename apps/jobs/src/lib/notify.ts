import { eq } from "drizzle-orm";
import { createDb, schema } from "@soc/db";
import {
  decide,
  deliver,
  openChannel,
  type Alert,
  type AlertSeverity,
  type DeliveryDeps,
} from "@soc/notify";
import type { Env, JobsConfig } from "../env.ts";

export function deliveryDeps(config: JobsConfig, now: number): DeliveryDeps {
  return {
    mail: config.mail,
    telegramToken: config.telegramToken,
    telegramApi: config.telegramApi,
    dohUrl: config.dohUrl,
    now,
  };
}

/**
 * Sends a site-health message (down, back up, certificate) to the org's
 * verified channels that take this severity right now. Quiet hours and
 * minimum severity apply as for incidents. Returns how many got it.
 */
export async function notifyChannels(
  env: Env,
  config: JobsConfig,
  orgId: string,
  alert: Alert,
  severity: AlertSeverity,
  now: number,
): Promise<number> {
  const rows = await createDb(env)
    .forOrg(orgId)
    .select(schema.notificationChannels, {
      where: eq(schema.notificationChannels.enabled, true),
      limit: 50,
    });
  let sent = 0;
  for (const row of rows) {
    if (decide(row, severity, now) !== "send") continue;
    try {
      await deliver(await openChannel(config.encryptionKey, row), alert, deliveryDeps(config, now));
      sent += 1;
    } catch (err) {
      // Name only: delivery errors can echo channel addresses.
      console.error("health alert failed", row.type, err instanceof Error ? err.name : "unknown");
    }
  }
  return sent;
}
