/**
 * Server SDK for Node.js (SPEC §6 Method 4): Express, Fastify and Next.js.
 *
 *   const monitor = createMonitor({ code: process.env.SITEWARDEN_CODE });
 *   app.use(monitor.express());
 *   monitor.auth({ type: "login.failure", identifier: email, reason: "bad_password", req });
 */
import { needsDetail, VERIFY_PATH, type ServerEvent, type ServerEventType } from "@soc/shared";
import { IngestClient, type ClientOptions, type ClientStats } from "./client.ts";
import { BlockGuard } from "./blocklist.ts";
import { hashIdentifier, maskIdentifier } from "./identity.ts";
import { clientIp, describeRequest, header, splitUrl, type RequestLike } from "./request.ts";

export interface MonitorOptions extends ClientOptions {
  /** Your own login pages, if they aren't called /login, /signin or /wp-login.php. */
  loginPaths?: string[];
  /**
   * Turn away addresses on your site's block list with a 403, as the Cloudflare
   * connector and WordPress plugin do. Off by default. The list comes from your
   * dashboard (allow entries win) and is refreshed in the background; it fails
   * open, so a list that can't be fetched never blocks a real visitor.
   */
  block?: boolean;
  /**
   * How to read the visitor's address, for setups the default can't know
   * (say, a CDN that sets its own header). Return only what you can trust.
   */
  clientIp?: (req: RequestLike) => string;
  /**
   * For serverless hosts, which stop a function once it has answered: keeps it
   * going until the report is sent. Found by itself on Vercel; elsewhere pass
   * your host's own function.
   */
  waitUntil?: WaitUntil;
}
export type WaitUntil = (promise: Promise<unknown>) => void;
export type { RequestLike } from "./request.ts";
export { maskIdentifier } from "./identity.ts";
export { clientIp };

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
  setHeader?: (name: string, value: string) => unknown;
  end?: (body: string) => unknown;
  once: (event: "finish" | "close", fn: () => void) => unknown;
}

interface FastifyReplyLike {
  statusCode: number;
  elapsedTime?: number;
  getHeader?: (name: string) => unknown;
  header: (name: string, value: string) => unknown;
  send: (body: string) => unknown;
}

interface FastifyLike {
  addHook(
    name: "onRequest" | "onResponse",
    fn: (request: RequestLike & { raw?: RequestLike }, reply: FastifyReplyLike) => Promise<unknown>,
  ): unknown;
}

export interface Monitor {
  /** False when it wasn't given a usable connection: every call then does nothing. */
  readonly enabled: boolean;
  /** Records one finished request. Adapters call this for you. */
  request(
    req: RequestLike,
    outcome: { status: number; durationMs: number; bytes?: number; contentType?: string },
  ): void;
  auth(input: AuthInput): void;
  event(type: OtherType, input?: { req?: RequestLike; reason?: string; identifier?: string }): void;
  /** Express/Connect middleware. Add it before your routes. */
  express(): (req: RequestLike, res: NodeResponse, next: () => void) => void;
  /** Fastify plugin (register with fastify.register). */
  fastify(): (instance: FastifyLike, _opts: unknown, done: () => void) => void;
  /**
   * Next.js: call it in proxy.ts (middleware.ts before Next.js 16) with the
   * request and the event. Return what it returns, if anything: that's the
   * answer to the ownership check.
   */
  next(request: Request, event?: { waitUntil(p: Promise<unknown>): void }): Response | undefined;
  flush(): Promise<void>;
  close(): Promise<void>;
  stats(): ClientStats;
}

/** What `waitUntil` from @vercel/functions uses, without needing that package. */
function vercelWaitUntil(): WaitUntil | undefined {
  const context = (globalThis as Record<symbol, unknown>)[Symbol.for("@vercel/request-context")] as
    { get?: () => { waitUntil?: WaitUntil } | undefined } | undefined;
  return context?.get?.()?.waitUntil;
}

/** "text/html" from whatever a framework's getHeader returns. */
const mediaType = (v: unknown) =>
  typeof v === "string" ? v.split(";", 1)[0]?.trim().slice(0, 64) || undefined : undefined;

/**
 * How long a Next.js instance waits for more requests before it reports the
 * routine ones. One page view is a handful of requests: one report is enough.
 */
export const NEXT_WAIT_MS = 3_000;

/** Has the shape of a monitor and does nothing. */
function disabled(): Monitor {
  const nothing = () => undefined;
  return {
    enabled: false,
    request: nothing,
    auth: nothing,
    event: nothing,
    express: () => (_req, _res, next) => next(),
    fastify: () => (_instance, _opts, done) => done(),
    next: nothing,
    flush: async () => undefined,
    close: async () => undefined,
    stats: () => ({ queued: 0, sent: 0, dropped: 0, failed: 0 }),
  };
}

/**
 * Never throws: a missing or mistyped connection code must not stop your app
 * from starting. It says so once and monitoring stays off (`enabled` tells).
 */
export function createMonitor(options: MonitorOptions): Monitor {
  let client: IngestClient;
  try {
    client = new IngestClient(options);
  } catch (err) {
    const problem = err instanceof Error ? err : new Error(String(err));
    if (options.onError) options.onError(problem);
    else console.warn(`${problem.message} Monitoring is off.`);
    return disabled();
  }
  const guard = options.block ? new BlockGuard(() => client.lists(), options.onError) : undefined;
  /** The address and user agent block mode decides on, read the way events are. */
  const subjectOf = (req: RequestLike) => ({
    ip: (options.clientIp ?? clientIp)(req),
    ua: header(req, "user-agent"),
  });

  const logins = new Set((options.loginPaths ?? []).map((p) => p.toLowerCase()));
  const safe = (fn: () => void) => {
    try {
      fn();
    } catch (err) {
      options.onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  };

  const isLoginPage = (req: RequestLike) =>
    logins.size > 0 &&
    logins.has(
      (req.originalUrl ?? req.url ?? "/")
        .split(/[?#]/, 1)[0]
        ?.replace(/(.)\/+$/, "$1")
        .toLowerCase() ?? "",
    );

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
    const base = req ? describeRequest(req, options.clientIp) : { ip: "unknown" };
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

  let soon: Promise<void> | null = null;
  const flushSoon = () =>
    (soon ??= new Promise<void>((resolve) => setTimeout(resolve, NEXT_WAIT_MS)).then(() => {
      soon = null;
      return flushAll();
    }));

  /**
   * Asks a serverless host to wait for one request's report. Called when the
   * request starts, while the host still knows which one it is; the function
   * it returns is called when the request is over.
   */
  function hold(): ((status: number) => void) | undefined {
    let settle: () => void = () => undefined;
    try {
      const wait = options.waitUntil ?? vercelWaitUntil();
      if (!wait) return undefined;
      wait(new Promise<void>((resolve) => (settle = resolve)));
    } catch {
      return undefined;
    }
    return (status) => void (status >= 400 ? flushAll() : flushSoon()).finally(settle);
  }

  /** The website answers its own ownership check, so nobody has to edit DNS. */
  const proof = (req: RequestLike) =>
    client.verifyToken && splitUrl(req).path === VERIFY_PATH ? client.verifyToken : null;

  const monitor: Monitor = {
    enabled: true,
    request(req, outcome) {
      safe(() =>
        emit("request", req, {
          status: outcome.status,
          durationMs: Math.max(0, Math.round(outcome.durationMs * 10) / 10),
          bytes: outcome.bytes,
          contentType: outcome.contentType,
          loginPage: isLoginPage(req) || undefined,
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
        const token = proof(req);
        if (token && res.setHeader && res.end) {
          res.setHeader("content-type", "text/plain; charset=utf-8");
          res.setHeader("cache-control", "no-store");
          res.end(token);
          return;
        }
        const start = performance.now();
        const release = hold();
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          const len = Number(res.getHeader?.("content-length"));
          monitor.request(req, {
            status: res.statusCode,
            durationMs: performance.now() - start,
            bytes: Number.isFinite(len) ? len : undefined,
            contentType: mediaType(res.getHeader?.("content-type")),
          });
          release?.(res.statusCode);
        };
        res.once("finish", finish);
        res.once("close", finish);
        if (guard && res.end && guard.blocked(subjectOf(req))) {
          res.statusCode = 403;
          res.setHeader?.("content-type", "text/plain; charset=utf-8");
          res.end("Forbidden");
          return;
        }
        next();
      };
    },
    fastify() {
      return (instance, _opts, done) => {
        const releases = new WeakMap<object, (status: number) => void>();
        instance.addHook("onRequest", async (request, reply) => {
          const token = proof(request);
          const release = token ? undefined : hold();
          if (release) releases.set(request, release);
          if (token) {
            reply.header("content-type", "text/plain; charset=utf-8");
            reply.header("cache-control", "no-store");
            return reply.send(token);
          }
          if (guard && guard.blocked(subjectOf(request))) {
            reply.statusCode = 403;
            reply.header("content-type", "text/plain; charset=utf-8");
            return reply.send("Forbidden");
          }
          return undefined;
        });
        instance.addHook("onResponse", async (request, reply) => {
          const { raw } = request;
          monitor.request(
            raw
              ? {
                  method: raw.method,
                  url: raw.url,
                  headers: raw.headers,
                  socket: raw.socket,
                  // Worked out by Fastify when "trustProxy" is on.
                  ip: request.ip,
                  ips: request.ips,
                }
              : request,
            {
              status: reply.statusCode,
              durationMs: reply.elapsedTime ?? 0,
              contentType: mediaType(reply.getHeader?.("content-type")),
            },
          );
          releases.get(request)?.(reply.statusCode);
        });
        done();
      };
    },
    next(request, event) {
      const req = { method: request.method, url: request.url, headers: request.headers };
      const token = proof(req);
      if (token)
        return new Response(token, {
          headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
        });
      if (guard && guard.blocked(subjectOf(req))) {
        safe(() => {
          emit("request", req, { status: 403 });
          event?.waitUntil(flushAll());
        });
        return new Response("Forbidden", {
          status: 403,
          headers: { "content-type": "text/plain; charset=utf-8" },
        });
      }
      // This runs before the page, so the status isn't known yet.
      safe(() => {
        emit("request", req, {});
        const routine = !needsDetail({ type: "request", ts: 0, ...describeRequest(req) });
        event?.waitUntil(routine ? flushSoon() : flushAll());
      });
      return undefined;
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
