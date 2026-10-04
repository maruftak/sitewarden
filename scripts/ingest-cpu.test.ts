/**
 * CPU budget for one /v1/events call (SPEC §15 M2): parse + validate a full
 * 100-event batch, verify its HMAC and build its Analytics Engine points. The
 * free plan allows 10 ms CPU per request. Runs the same pure code in Node;
 * workerd's V8 is comparable, and the median keeps CI noise out.
 */
import { expect, test } from "vitest";
import { classifyEvent, eventFields } from "../apps/ingest/src/lib/points.ts";
import {
  signBody,
  signingKeyFromSecret,
  verifySignature,
} from "../apps/ingest/src/lib/signature.ts";
import {
  eventBatchSchema,
  FREE_TIER,
  INGEST_LIMITS,
  toDataPoint,
} from "../packages/shared/src/index.ts";

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";

function batch(): string {
  const events = Array.from({ length: INGEST_LIMITS.eventsMaxCount }, (_, i) => ({
    type: i % 10 === 0 ? "auth.login.failure" : "request",
    ts: Date.now(),
    ip: `203.0.113.${i % 250}`,
    method: "GET",
    path: `/products/${i}?q=${"%27%20OR%201%3D1--".repeat(4)}`,
    status: i % 7 === 0 ? 404 : 200,
    ua: UA,
    durationMs: 23,
    bytes: 18_000,
    country: "GB",
    asn: 2856,
    identifierHash: "f".repeat(64),
  }));
  return JSON.stringify({ events });
}

async function handle(key: string, ts: string, sig: string, body: string): Promise<number> {
  const check = await verifySignature(key, ts, sig, body, Date.now());
  if (!check.ok) throw new Error(check.reason);
  const parsed = eventBatchSchema.parse(JSON.parse(body));
  return parsed.events.map((e) =>
    toDataPoint(
      "site",
      eventFields("shop.example", e, "sdk", { bot: classifyEvent(e), visitorHash: "" }),
    ),
  ).length;
}

test("a full 100-event batch stays well inside 10 ms of CPU", async () => {
  const key = await signingKeyFromSecret("sk_live_benchmark");
  const body = batch();
  const ts = String(Date.now());
  const sig = await signBody(key, ts, body);
  for (let i = 0; i < 20; i++) await handle(key, ts, sig, body); // warm the JIT
  const runs: number[] = [];
  for (let i = 0; i < 50; i++) {
    const start = performance.now();
    expect(await handle(key, ts, sig, body)).toBe(100);
    runs.push(performance.now() - start);
  }
  runs.sort((a, b) => a - b);
  const median = runs[Math.floor(runs.length / 2)] ?? Infinity;
  console.log(
    `events batch CPU: median ${median.toFixed(2)} ms, max ${runs.at(-1)?.toFixed(2)} ms`,
  );
  expect(median).toBeLessThan(FREE_TIER.workersCpuMsPerRequest / 2);
});
