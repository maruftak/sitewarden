import { checkConnection, siteOf } from "./send.ts";
import type { Env } from "./index.ts";

export const VERSION = "1.0.0";

const STATUS_CACHE_MS = 15_000;
let lastStatus = { at: 0, result: "" };

/** Test hook: forget the last status check. */
export function resetStatus(): void {
  lastStatus = { at: 0, result: "" };
}

/** Whether the connector's settings work, checked at most every few seconds. */
export async function status(env: Env): Promise<Response> {
  if (Date.now() - lastStatus.at > STATUS_CACHE_MS)
    lastStatus = { at: Date.now(), result: await checkConnection(siteOf(env)) };
  return Response.json(
    {
      connector: "sitewarden-cloudflare",
      version: VERSION,
      connection: lastStatus.result,
      buffered: Boolean(env.BUFFER),
      blocking: env.BLOCK_MODE === "on",
    },
    { headers: { "cache-control": "no-store", "x-robots-tag": "noindex" } },
  );
}
