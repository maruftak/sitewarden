import type { TrafficStore } from "@soc/shared";
import type { AppContext } from "../../context.ts";
import { trafficStoreKind } from "../../env.ts";
import { aeQuery, aeStore } from "./ae.ts";

export { AeQueryError } from "./ae.ts";

/** The traffic read side for this deployment, or null when analytics isn't configured. */
export function trafficStoreFor(c: AppContext): TrafficStore | null {
  const cfg = c.var.config;
  if (trafficStoreKind(cfg) === "dev") return c.var.db.devTraffic;
  if (!cfg.CF_ACCOUNT_ID || !cfg.CF_API_TOKEN) return null;
  return aeStore(
    cfg.TRAFFIC_DATASET,
    aeQuery({
      accountId: cfg.CF_ACCOUNT_ID,
      apiToken: cfg.CF_API_TOKEN,
      dataset: cfg.TRAFFIC_DATASET,
      cache: caches.default,
    }),
  );
}
