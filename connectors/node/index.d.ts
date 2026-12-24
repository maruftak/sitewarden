/**
 * SiteWarden for Node.js: Express, Fastify and Next.js.
 *
 * Written by hand and checked against the source by
 * connectors/test/node-types.ts, so that it needs nothing else installed.
 */

/** The parts of a Node or Fetch request that are read. */
export interface RequestLike {
  method?: string;
  url?: string;
  originalUrl?: string;
  /** Set by Express and Fastify. */
  ip?: string;
  /** Express: filled only when "trust proxy" is on. */
  ips?: string[];
  headers: Record<string, string | string[] | undefined> | Headers;
  socket?: { remoteAddress?: string };
}

export interface MonitorOptions {
  /** The connection code from your site's Connect page. Private: it holds your site's secret key. */
  code?: string;
  /** Instead of `code`: its three parts. */
  siteKey?: string;
  secretKey?: string;
  endpoint?: string;
  /** Your own login pages, if they aren't called /login, /signin or /wp-login.php. */
  loginPaths?: string[];
  /**
   * Turn away addresses on your site's block list with a 403, like the
   * Cloudflare connector and the WordPress plugin. Off by default. The list
   * comes from your dashboard (allow entries win), is refreshed in the
   * background, and fails open, so a list that can't be fetched never blocks a
   * real visitor.
   */
  block?: boolean;
  /** Reads the visitor's address in setups the default can't know. Return only what you can trust. */
  clientIp?: (req: RequestLike) => string;
  /** Keeps a serverless function going until the report is sent. Found by itself on Vercel. */
  waitUntil?: (promise: Promise<unknown>) => void;
  /** How often waiting events are sent. Default: 5 seconds. */
  flushIntervalMs?: number;
  /** Events per delivery, at most 100. Default: 50. */
  maxBatch?: number;
  /** Events kept while SiteWarden can't be reached. Default: 1,000. */
  maxQueue?: number;
  fetch?: typeof fetch;
  /** Told about problems with setting up or sending. Nothing is ever thrown into your app. */
  onError?: (err: Error) => void;
}

export type AuthType =
  "login.success" | "login.failure" | "logout" | "password_reset" | "mfa.failure";

export type OtherType = "account.created" | "account.role_changed" | "admin.action" | "app.error";

export interface AuthInput {
  type: AuthType;
  /** Username or email. Hashed on your server; never sent. */
  identifier?: string;
  /** In a few words, for example "bad_password". */
  reason?: string;
  req?: RequestLike;
}

export interface ClientStats {
  queued: number;
  sent: number;
  dropped: number;
  failed: number;
}

export interface Monitor {
  /** False when there is no usable connection code: every call then does nothing. */
  readonly enabled: boolean;
  /** Records one finished request. The adapters below do this for you. */
  request(
    req: RequestLike,
    outcome: { status: number; durationMs: number; bytes?: number; contentType?: string },
  ): void;
  /** Records a sign-in, successful or not. */
  auth(input: AuthInput): void;
  event(type: OtherType, input?: { req?: RequestLike; reason?: string; identifier?: string }): void;
  /** Express middleware: `app.use(monitor.express())`, before your routes. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- fits every version's own types
  express(): (req: any, res: any, next: () => void) => void;
  /** Fastify: call it with your app, `monitor.fastify()(app, {}, () => {})`. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- as above
  fastify(): (instance: any, options: unknown, done: () => void) => void;
  /** Next.js: call it in proxy.ts (middleware.ts before Next.js 16). Return its answer, if it has one. */
  next(request: Request, event?: { waitUntil(p: Promise<unknown>): void }): Response | undefined;
  /** Sends what is waiting. Call it before a script or serverless function ends. */
  flush(): Promise<void>;
  /** The same, and stops the timer. */
  close(): Promise<void>;
  stats(): ClientStats;
}

/** Never throws: without a valid connection code it says so once and does nothing. */
export function createMonitor(options: MonitorOptions): Monitor;

/** "jane@gmail.com" becomes "j***@g***.com". */
export function maskIdentifier(identifier: string): string;

/** The visitor's address, believing forwarding headers only from Cloudflare or your own network. */
export function clientIp(req: RequestLike): string;

export function header(req: RequestLike, name: string): string | undefined;

/** How long a Next.js instance waits for more requests before it reports the routine ones. */
export const NEXT_WAIT_MS: number;
