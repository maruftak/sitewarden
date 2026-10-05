/**
 * Server SDK for Node.js (SPEC §6 Method 4): Express, Fastify and Next.js.
 *
 *   const monitor = createMonitor({ siteKey, secretKey, endpoint });
 *   app.use(monitor.express());
 *   monitor.auth({ type: "login.failure", identifier: email, reason: "bad_password", req });
 */
import type { ServerEvent, ServerEventType } from "@soc/shared";
import { IngestClient, type ClientOptions, type ClientStats } from "./client.ts";
import { hashIdentifier, maskIdentifier } from "./identity.ts";
import { describeRequest, header, type RequestLike } from "./request.ts";

export type { ClientOptions as MonitorOptions } from "./client.ts";
export type { RequestLike } from "./request.ts";
export { maskIdentifier } from "./identity.ts";

export type AuthType =
  "login.success" | "login.failure" | "logout" | "password_reset" | "mfa.failure";

export interface AuthInput {
  type: AuthType;
  /** Username or email. Hashed here; never sent. */
  identifier?: string;
  reason?: string;
  req?: RequestLike;
}

export type OtherType = Exclude<ServerEventType, "request" | "pageview" | `auth.${string}`>;

interface NodeResponse {
  statusCode: number;
  getHeader?: (name: string) => unknown;
  once: (event: "finish" | "close", fn: () => void) => unknown;
}

interface FastifyLike {
  addHook(
    name: "onResponse",
    fn: (
      request: RequestLike & { raw?: RequestLike },
      reply: { statusCode: number; elapsedTime?: number },
    ) => Promise<void>,
  ): unknown;
}

export interface Monitor {
  /** Records one finished request. Adapters call this for you. */
  request(req: RequestLike, outcome: { status: number; durationMs: number; bytes?: number }): void;
  auth(input: AuthInput): void;
  event(type: OtherType, input?: { req?: RequestLike; reason?: string; identifier?: string }): void;
  /** Express/Connect middleware. */
  express(): (req: RequestLike, res: NodeResponse, next: () => void) => void;
  /** Fastify plugin (register with fastify.register). */
  fastify(): (instance: FastifyLike, _opts: unknown, done: () => void) => void;
  /** Next.js middleware hook: call with the request and the middleware event. */
  next(request: Request, event?: { waitUntil(p: Promise<unknown>): void }): void;
  flush(): Promise<void>;
  close(): Promise<void>;
  stats(): ClientStats;
}

export function createMonitor(options: ClientOptions): Monitor {
  const client = new IngestClient(options);
  const safe = (fn: () => void) => {
    try {
      fn();
    } catch (err) {
      options.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  };

  async function identity(identifier: string | undefined) {
    if (!identifier) return {};
    return {
      identifierHash: await hashIdentifier(await client.key(), identifier),
      identifierHint: maskIdentifier(identifier),
    };
  }

  /** Events still being hashed; flush() waits for them so nothing is skipped. */
  const pending = new Set<Promise<void>>();
  /**
   * Events join the queue in the order they happened, however long hashing
   * an identifier takes: "a login that worked after failures" depends on it.
   */
  let tail: Promise<void> = Promise.resolve();

  function emit(
    type: ServerEventType,
    req: RequestLike | undefined,
    extra: Partial<ServerEvent>,
    identifier?: string,
  ) {
    const ts = Date.now();
    const base = req ? describeRequest(req) : { ip: "unknown" };
    const id = identity(identifier);
    // Handled below, after the events before it; this only marks it as handled.
    id.catch(() => undefined);
    const p = tail
      .then(() => id)
      .then((ids) => client.push({ type, ts, ...base, ...extra, ...ids } as ServerEvent))
      .catch((err: unknown) =>
        options.onError?.(err instanceof Error ? err : new Error(String(err))),
      )
      .finally(() => pending.delete(p));
    tail = p;
    pending.add(p);
  }

  async function flushAll() {
    await Promise.all([...pending]);
    await client.flush();
  }

  const monitor: Monitor = {
    request(req, outcome) {
      safe(() =>
        emit("request", req, {
          status: outcome.status,
          durationMs: Math.max(0, Math.round(outcome.durationMs * 10) / 10),
          bytes: outcome.bytes,
        }),
      );
    },
    auth(input) {
      safe(() =>
        emit(
          `auth.${input.type}` as ServerEventType,
          input.req,
          { reason: input.reason?.slice(0, 64) },
          input.identifier,
        ),
      );
    },
    event(type, input = {}) {
      safe(() => emit(type, input.req, { reason: input.reason?.slice(0, 64) }, input.identifier));
    },
    express() {
      return (req, res, next) => {
        const start = performance.now();
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          const len = Number(res.getHeader?.("content-length"));
          monitor.request(req, {
            status: res.statusCode,
            durationMs: performance.now() - start,
            bytes: Number.isFinite(len) ? len : undefined,
          });
        };
        res.once("finish", finish);
        res.once("close", finish);
        next();
      };
    },
    fastify() {
      return (instance, _opts, done) => {
        instance.addHook("onResponse", async (request, reply) => {
          monitor.request(request.raw ?? request, {
            status: reply.statusCode,
            durationMs: reply.elapsedTime ?? 0,
          });
        });
        done();
      };
    },
    next(request, event) {
      // Middleware runs before the page, so the status isn't known yet.
      safe(() =>
        emit("request", { method: request.method, url: request.url, headers: request.headers }, {}),
      );
      event?.waitUntil(flushAll());
    },
    flush: flushAll,
    close: async () => {
      await Promise.all([...pending]);
      await client.close();
    },
    stats: () => ({ ...client.stats }),
  };
  return monitor;
}

export { header };
