/**
 * A stand-in for the ingest service that is as strict as the real one: it
 * checks every signature with the same rules and every event against the same
 * schema, and keeps what arrived. All connectors are tested against it.
 *
 * Run by hand:  node --experimental-transform-types connectors/test/ingest.ts 8799 out.jsonl
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { appendFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { connectionCode, eventBatchSchema, INGEST_LIMITS, type ServerEvent } from "@soc/shared";

export interface Delivery {
  source: string;
  userAgent: string;
  events: ServerEvent[];
}

export interface ListRow {
  kind: "allow" | "block";
  match: string;
  value: string;
  expiresAt?: number | null;
}

/** What the real service answers before a site is verified, when it's down... */
export type Mood = "ok" | "unverified" | "down" | "busy";

export class StandIn {
  readonly siteKey = `pk_live_${randomBytes(12).toString("hex")}`;
  readonly secretKey = `sk_live_${randomBytes(32).toString("base64url")}`;
  readonly verifyToken = randomBytes(16).toString("hex");
  readonly deliveries: Delivery[] = [];
  /** Every call that was refused, and why. */
  readonly refused: string[] = [];
  readonly seen = new Set<string>();
  lists: ListRow[] = [];
  mood: Mood = "ok";
  /** Milliseconds this service's clock runs ahead of the connector's. */
  clockAhead = 0;
  origin = "";
  private server: Server;

  constructor(private readonly onDelivery: (d: Delivery) => void = () => {}) {
    this.server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const [status, body] = this.answer(req, Buffer.concat(chunks));
        res.sendDate = false;
        res.setHeader("date", new Date(this.now()).toUTCString());
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(body));
      });
    });
  }

  async start(port = 0): Promise<this> {
    await new Promise<void>((done) => this.server.listen(port, "127.0.0.1", done));
    this.origin = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
    return this;
  }

  stop(): Promise<void> {
    this.server.closeAllConnections();
    return new Promise((done) => this.server.close(() => done()));
  }

  get code(): string {
    const { origin: endpoint, siteKey, secretKey, verifyToken } = this;
    return connectionCode({ endpoint, siteKey, secretKey, verifyToken });
  }

  get events(): ServerEvent[] {
    return this.deliveries.flatMap((d) => d.events);
  }

  private now(): number {
    return Date.now() + this.clockAhead;
  }

  private refuse(status: number, error: string): [number, unknown] {
    this.refused.push(error);
    return [status, { error }];
  }

  private answer(req: IncomingMessage, raw: Buffer): [number, unknown] {
    if (this.mood === "down") return this.refuse(503, "down");
    if (this.mood === "busy") return this.refuse(429, "rate_limited");
    const path = `${req.method} ${req.url}`;
    if (path !== "POST /v1/events" && path !== "GET /v1/blocklist")
      return this.refuse(404, "not_found");
    if (raw.length > INGEST_LIMITS.eventsMaxBytes) return this.refuse(413, "too_large");
    const header = (name: string) => String(req.headers[name] ?? "");
    if (this.mood === "unverified" || header("x-site-key") !== this.siteKey)
      return this.refuse(401, "unknown_key");
    const ts = header("x-timestamp");
    if (!/^\d{1,15}$/.test(ts) || Math.abs(this.now() - Number(ts)) > INGEST_LIMITS.hmacMaxSkewMs)
      return this.refuse(401, "stale");
    const key = createHash("sha256").update(this.secretKey).digest("hex");
    const expected = createHmac("sha256", key).update(`${ts}.`).update(raw).digest();
    const given = Buffer.from(header("x-signature"), "hex");
    if (given.length !== expected.length || !timingSafeEqual(given, expected))
      return this.refuse(401, "bad_signature");
    if (path === "GET /v1/blocklist") return [200, { entries: this.lists }];
    if (this.seen.has(header("x-signature"))) return this.refuse(401, "replayed");
    this.seen.add(header("x-signature"));

    let json: unknown;
    try {
      json = JSON.parse(raw.toString("utf8"));
    } catch {
      return this.refuse(400, "invalid");
    }
    const parsed = eventBatchSchema.safeParse(json);
    if (!parsed.success) return this.refuse(400, "invalid");
    const delivery: Delivery = {
      source: header("x-source"),
      userAgent: header("user-agent"),
      events: parsed.data.events,
    };
    this.deliveries.push(delivery);
    this.onDelivery(delivery);
    return [202, { accepted: delivery.events.length }];
  }

  /** Waits until something matching has arrived. */
  async until(what: string, found: (events: ServerEvent[]) => boolean, ms = 15_000): Promise<void> {
    const end = Date.now() + ms;
    while (!found(this.events)) {
      if (Date.now() > end)
        throw new Error(
          `Still waiting for ${what}. Got ${JSON.stringify(this.events.map((e) => [e.type, e.path, e.reason]))}, refused ${JSON.stringify(this.refused)}`,
        );
      await new Promise((r) => setTimeout(r, 50));
    }
  }
}

if (process.argv[1] === import.meta.filename) {
  const out = process.argv[3];
  const s = await new StandIn((d) => {
    for (const e of d.events) {
      const line = JSON.stringify({ source: d.source, ...e });
      if (out) appendFileSync(out, `${line}\n`);
      else process.stdout.write(`${line}\n`);
    }
  }).start(Number(process.argv[2] ?? 8799));
  process.stdout.write(`${s.code}\n`);
}
