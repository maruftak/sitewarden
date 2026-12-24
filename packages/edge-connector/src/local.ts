/**
 * What this isolate has seen and not handed on yet. One Durable Object call
 * per batch keeps the customer well inside their free plan; a timer after the
 * response makes sure the last visitor of a quiet hour is reported too.
 */
import type { ServerEvent } from "@soc/shared";
import { isUrgent, loginPaths } from "./events.ts";
import { Folder } from "./fold.ts";
import type { Env } from "./index.ts";
import { sendConfig, sendEvents } from "./send.ts";

const BATCH_MAX = 25;
const DIRECT_MAX = 500;
/**
 * How long an event may wait here. Without a buffer (the connector was pasted
 * into Cloudflare's editor, which can't create one) this isolate folds and
 * sends by itself; work after a response may take 30 seconds at most.
 */
export const WAIT_MS = { urgent: 1_000, routine: 10_000, direct: 20_000 };

let waiting: ServerEvent[] = [];
/** When the earliest timer will hand the batch on; 0 when none is set. */
let dueAt = 0;

/** Test hook: forget this isolate's batch. */
export function resetLocal(): void {
  waiting = [];
  dueAt = 0;
}

async function handOn(env: Env): Promise<void> {
  const batch = waiting;
  waiting = [];
  dueAt = 0;
  if (!batch.length) return;
  if (env.BUFFER) {
    try {
      await env.BUFFER.get(env.BUFFER.idFromName("buffer")).add(batch);
    } catch {
      // The daily free allowance ran out, or a restart: try again with the next batch.
      waiting = [...batch, ...waiting].slice(-DIRECT_MAX);
    }
    return;
  }
  const logins = loginPaths(env.LOGIN_PATHS);
  const routine = new Folder();
  const events: ServerEvent[] = [];
  for (const e of batch) {
    if (e.type === "pageview" || isUrgent(e, logins)) events.push(e);
    else routine.add(e);
  }
  const failed = await sendEvents(sendConfig(env), [...events, ...routine.drain()]);
  waiting = [...failed, ...waiting].slice(-DIRECT_MAX);
}

const pause = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export function enqueue(
  env: Env,
  ctx: ExecutionContext,
  event: ServerEvent,
  now = Date.now(),
): void {
  waiting.push(event);
  const quietly = (p: Promise<void>) => ctx.waitUntil(p.catch(() => undefined));
  // Checked by remainder, so a buffer that is refusing calls isn't asked at every request.
  if (waiting.length % (env.BUFFER ? BATCH_MAX : DIRECT_MAX) === 0) return quietly(handOn(env));
  const wait = isUrgent(event, loginPaths(env.LOGIN_PATHS))
    ? WAIT_MS.urgent
    : env.BUFFER
      ? WAIT_MS.routine
      : WAIT_MS.direct;
  // A timer lives with the request that set it, so a stale one (its isolate
  // was paused) is replaced rather than waited for.
  if (dueAt > now && dueAt <= now + wait) return;
  dueAt = now + wait;
  quietly(pause(wait).then(() => handOn(env)));
}
