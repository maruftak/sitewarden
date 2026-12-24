import {
  Folder,
  ingestOrigin,
  INGEST_LIMITS,
  needsDetail,
  PUBLIC_KEY_RE,
  readConnectionCode,
  SECRET_KEY_RE,
  type ServerEvent,
  type SiteConnection,
} from "@soc/shared";
import { hmacHex, sha256Hex } from "./crypto.ts";
import { parseLists, type Lists } from "./blocklist.ts";

export interface ClientOptions {
  /** The connection code from your site's Connect page. Holds the three values below. */
  code?: string;
  siteKey?: string;
  secretKey?: string;
  /** Ingest base URL, e.g. https://in.example.com */
  endpoint?: string;
  flushIntervalMs?: number;
  maxBatch?: number;
  maxQueue?: number;
  fetch?: typeof fetch;
  /** Called with delivery problems. Never throws into your app. */
  onError?: (err: Error) => void;
}

export interface ClientStats {
  queued: number;
  sent: number;
  dropped: number;
  failed: number;
}

const DEFAULTS = { flushIntervalMs: 5_000, maxBatch: 50, maxQueue: 1_000 };

/** The connection from a code or from separate values; says what's wrong with either. */
export function connectionFrom(o: ClientOptions): SiteConnection {
  if (o.code !== undefined) {
    const c = readConnectionCode(o.code);
    if (!c)
      throw new Error(
        "SiteWarden: the connection code isn't valid. Copy all of it again from your site's Connect page.",
      );
    return c;
  }
  if (!PUBLIC_KEY_RE.test(o.siteKey ?? ""))
    throw new Error("SiteWarden: siteKey must be a pk_live_ key");
  if (!SECRET_KEY_RE.test(o.secretKey ?? ""))
    throw new Error("SiteWarden: secretKey must be an sk_live_ key");
  const endpoint = ingestOrigin(o.endpoint ?? "");
  if (!endpoint) throw new Error("SiteWarden: endpoint must be an https address");
  return { endpoint, siteKey: o.siteKey ?? "", secretKey: o.secretKey ?? "" };
}

/**
 * Batches events and posts them signed (SPEC §6 Method 4): every 5 seconds or
 * 50 events, with a bounded queue so an outage never grows the customer's
 * memory. Oldest events are dropped first, and counted. Repeats of a routine
 * request wait as one event with a count.
 */
export class IngestClient {
  private queue: ServerEvent[] = [];
  private routine = new Folder();
  private readonly connection: SiteConnection;
  private timer: ReturnType<typeof setInterval> | null = null;
  private inFlight: Promise<void> | null = null;
  private signingKey: Promise<string>;
  private readonly opts: Required<
    Pick<ClientOptions, "flushIntervalMs" | "maxBatch" | "maxQueue" | "fetch">
  > &
    Pick<ClientOptions, "onError">;
  readonly stats: ClientStats = { queued: 0, sent: 0, dropped: 0, failed: 0 };

  constructor(options: ClientOptions) {
    this.connection = connectionFrom(options);
    this.opts = {
      ...DEFAULTS,
      ...(options.flushIntervalMs ? { flushIntervalMs: options.flushIntervalMs } : {}),
      ...(options.maxQueue ? { maxQueue: options.maxQueue } : {}),
      fetch: options.fetch ?? globalThis.fetch.bind(globalThis),
      onError: options.onError,
      maxBatch: Math.min(options.maxBatch ?? DEFAULTS.maxBatch, INGEST_LIMITS.eventsMaxCount),
    };
    this.signingKey = sha256Hex(this.connection.secretKey);
  }

  /** Proves who runs the website (VERIFY_PATH). */
  get verifyToken(): string | undefined {
    return this.connection.verifyToken;
  }

  /** The key used for signatures and identifier hashes (SHA-256 of the secret). */
  key(): Promise<string> {
    return this.signingKey;
  }

  /**
   * The site's allow and block lists for block mode, signed like an upload over
   * an empty body. Null on any failure, so the caller fails open.
   */
  async lists(): Promise<Lists | null> {
    try {
      const timestamp = String(Date.now());
      const signature = await hmacHex(await this.signingKey, `${timestamp}.`);
      const res = await this.opts.fetch(`${this.connection.endpoint}/v1/blocklist`, {
        headers: {
          "x-site-key": this.connection.siteKey,
          "x-timestamp": timestamp,
          "x-signature": signature,
        },
        signal: AbortSignal.timeout(5_000),
      });
      if (!res.ok) return null;
      return parseLists(await res.json());
    } catch {
      return null;
    }
  }

  push(event: ServerEvent): void {
    if (needsDetail(event)) this.enqueue(event);
    else this.routine.add(event);
    this.stats.queued = this.queue.length + this.routine.size;
    if (this.stats.queued >= this.opts.maxBatch) void this.flush();
    else this.startTimer();
  }

  private enqueue(event: ServerEvent): void {
    if (this.queue.length >= this.opts.maxQueue) {
      this.queue.shift();
      this.stats.dropped += 1;
    }
    this.queue.push(event);
  }

  private startTimer(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.flush(), this.opts.flushIntervalMs);
    // Never keep the customer's process alive just for us.
    (this.timer as { unref?: () => void }).unref?.();
  }

  /** Sends everything queued. Safe to call at any time; one send at a time. */
  async flush(): Promise<void> {
    while (this.inFlight) await this.inFlight;
    if (this.routine.size) {
      for (const e of this.routine.drain()) this.enqueue(e);
      this.queue.sort((a, b) => a.ts - b.ts);
    }
    if (this.queue.length === 0) {
      if (this.timer) clearInterval(this.timer);
      this.timer = null;
      return;
    }
    this.inFlight = this.sendSome().finally(() => (this.inFlight = null));
    await this.inFlight;
    if (this.queue.length >= this.opts.maxBatch) await this.flush();
  }

  private async sendSome(): Promise<void> {
    const batch = this.queue.splice(0, this.opts.maxBatch);
    this.stats.queued = this.queue.length;
    const body = JSON.stringify({ events: batch });
    const timestamp = String(Date.now());
    try {
      const signature = await hmacHex(await this.signingKey, `${timestamp}.${body}`);
      const res = await this.opts.fetch(`${this.connection.endpoint}/v1/events`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-site-key": this.connection.siteKey,
          "x-timestamp": timestamp,
          "x-signature": signature,
        },
        body,
        signal: AbortSignal.timeout(5_000),
      });
      if (res.ok) {
        this.stats.sent += batch.length;
        return;
      }
      if (res.status >= 500 || res.status === 429) throw new Error(`ingest busy (${res.status})`);
      // 4xx: wrong key, bad signature or bad data. Retrying won't help.
      this.stats.dropped += batch.length;
      this.report(
        new Error(`ingest rejected the batch (${res.status}); check siteKey and secretKey`),
      );
    } catch (err) {
      this.stats.failed += 1;
      this.requeue(batch);
      this.report(err instanceof Error ? err : new Error(String(err)));
    }
  }

  /** Puts a failed batch back at the front, within the queue bound. */
  private requeue(batch: ServerEvent[]): void {
    const room = this.opts.maxQueue - this.queue.length;
    if (room <= 0) {
      this.stats.dropped += batch.length;
      return;
    }
    const keep = batch.slice(-room);
    this.stats.dropped += batch.length - keep.length;
    this.queue.unshift(...keep);
    this.stats.queued = this.queue.length;
  }

  private report(err: Error): void {
    try {
      this.opts.onError?.(err);
    } catch {
      // A broken error handler must not break the app either.
    }
  }

  /** Flushes and stops the timer (call on shutdown). */
  async close(): Promise<void> {
    await this.flush();
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }
}
