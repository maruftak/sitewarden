import { createDb } from "@soc/db";
import { toDataPoint, type TrafficFields } from "@soc/shared";
import type { IngestConfig } from "../config.ts";
import type { Env } from "../env.ts";

/** One Analytics Engine point; locally also the D1 mirror (ADR 0009). */
export async function writeTraffic(
  env: Env,
  config: IngestConfig,
  siteId: string,
  fields: TrafficFields,
  now = Date.now(),
): Promise<void> {
  env.TRAFFIC.writeDataPoint(toDataPoint(siteId, fields));
  if (config.mirror) await createDb(env).devTraffic.insert(siteId, now, fields);
}
