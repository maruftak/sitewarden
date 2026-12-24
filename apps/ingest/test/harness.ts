import { createExecutionContext, env, waitOnExecutionContext } from "cloudflare:test";
import { createDb } from "@soc/db";
import { newId } from "@soc/shared";
import app from "../src/index.ts";
import type { Env } from "../src/env.ts";
import { fromDataPoint, type DataPoint, type TrafficFields } from "@soc/shared";
import { signBody, signingKeyFromSecret } from "../src/lib/signature.ts";

export const points: DataPoint[] = [];
/** Points as named fields, for readable assertions. */
export const written = (): TrafficFields[] => points.map(fromDataPoint);

export interface TestSite {
  orgId: string;
  siteId: string;
  domain: string;
  publicKey: string;
  secretKey: string;
}

let n = 0;

/** A site row with a known secret; verified unless told otherwise. */
export async function makeSite(
  opts: { verified?: boolean; domain?: string } = {},
): Promise<TestSite> {
  n += 1;
  const orgId = await createDb(env).organizations.create(`Org ${n}`, newId());
  const siteId = newId();
  const domain = opts.domain ?? `site${n}-${siteId.slice(-6)}.example`;
  const publicKey = `pk_live_${siteId.replace(/-/g, "").slice(-24)}`;
  const secretKey = `sk_live_secret${n}_${siteId}`;
  await env.DB.prepare(
    "INSERT INTO sites (id, org_id, domain_ascii, domain_display, public_key, secret_key_hash, verify_token, verified_at) VALUES (?, ?, ?, ?, ?, ?, 't', ?)",
  )
    .bind(
      siteId,
      orgId,
      domain,
      domain,
      publicKey,
      await signingKeyFromSecret(secretKey),
      opts.verified === false ? null : Date.now(),
    )
    .run();
  return { orgId, siteId, domain, publicKey, secretKey };
}

export function testEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...env,
    TRAFFIC: { writeDataPoint: (p) => void points.push(p as DataPoint) },
    ...overrides,
  } as Env;
}

let ip = 0;
export const nextIp = () => `198.51.100.${(ip = (ip % 250) + 1)}`;

export async function send(
  path: string,
  init: RequestInit & { cf?: Record<string, unknown> },
  e: Env = testEnv(),
): Promise<Response> {
  const headers = new Headers(init.headers);
  if (!headers.has("cf-connecting-ip")) headers.set("cf-connecting-ip", nextIp());
  const ctx = createExecutionContext();
  const res = await app.fetch(new Request(`https://in.test${path}`, { ...init, headers }), e, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

export const CHROME =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";

export function beacon(
  site: TestSite,
  body: Record<string, unknown> = {},
  headers: Record<string, string> = {},
) {
  return send("/v1/collect", {
    method: "POST",
    headers: {
      "content-type": "text/plain",
      origin: `https://${site.domain}`,
      "user-agent": CHROME,
      ...headers,
    },
    body: JSON.stringify({ k: site.publicKey, p: "/menu?table=4", sw: 1280, sh: 720, ...body }),
    cf: { country: "GB", asn: 2856 },
  });
}

export async function signedEvents(
  site: TestSite,
  payload: unknown,
  opts: {
    timestamp?: number;
    secret?: string;
    signature?: string;
    key?: string;
    env?: Env;
    /** X-Source and the sender's address, as a connector would have them. */
    source?: string;
    from?: string;
  } = {},
): Promise<{ res: Response; signature: string; body: string; timestamp: string }> {
  const body = typeof payload === "string" ? payload : JSON.stringify(payload);
  const timestamp = String(opts.timestamp ?? Date.now());
  const signature =
    opts.signature ??
    (await signBody(await signingKeyFromSecret(opts.secret ?? site.secretKey), timestamp, body));
  const res = await send(
    "/v1/events",
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-site-key": opts.key ?? site.publicKey,
        "x-timestamp": timestamp,
        "x-signature": signature,
        ...(opts.source ? { "x-source": opts.source } : {}),
        ...(opts.from ? { "cf-connecting-ip": opts.from } : {}),
      },
      body,
    },
    opts.env,
  );
  return { res, signature, body, timestamp };
}

/**
 * Makes the next D1 statement matching `pattern`, run by this Durable Object
 * instance, fail with an error that may follow a commit (so it isn't retried
 * in place). Returns whether it has fired.
 */
export function failNextQuery(instance: object, pattern: RegExp): () => boolean {
  let armed = true;
  const holder = instance as { env: { DB: D1Database } };
  const real = holder.env.DB;
  holder.env = {
    ...holder.env,
    DB: new Proxy(real, {
      get(target, prop) {
        if (prop !== "prepare") {
          const v: unknown = Reflect.get(target, prop, target);
          return typeof v === "function" ? (v as () => unknown).bind(target) : v;
        }
        return (q: string) => {
          if (!armed || !pattern.test(q)) return target.prepare(q);
          armed = false;
          const fail = async () => {
            throw new Error("D1_ERROR: Network connection lost.");
          };
          const stmt = { bind: () => stmt, run: fail, all: fail, raw: fail, first: fail };
          return stmt;
        };
      },
    }),
  };
  return () => !armed;
}
