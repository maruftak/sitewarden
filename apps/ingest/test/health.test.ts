import { exports } from "cloudflare:workers";
import { expect, test } from "vitest";
import { securityHeaders } from "@soc/shared";

const BASE = "https://example.com";
const profile = "ingest" as const;

test("health responds", async () => {
  const res = await exports.default.fetch(`${BASE}/health`);
  expect(res.status).toBe(200);
  expect(await res.json()).toEqual({ ok: true });
});

test.each(["/health", "/does-not-exist"])("%s carries security headers", async (path) => {
  const res = await exports.default.fetch(`${BASE}${path}`);
  for (const [k, v] of Object.entries(securityHeaders(profile))) {
    expect(res.headers.get(k)).toBe(v);
  }
});

test("unknown routes return JSON 404", async () => {
  const res = await exports.default.fetch(`${BASE}/nope`);
  expect(res.status).toBe(404);
  expect(await res.json()).toEqual({ error: "Not found" });
});

test("errors return a generic 500 without echoing details", async () => {
  const { Hono } = await import("hono");
  const { onError } = await import("../src/index.ts");
  const probe = new Hono().get("/boom", () => {
    throw new Error("secret detail <script>");
  });
  probe.onError(onError);
  const res = await probe.request("/boom");
  expect(res.status).toBe(500);
  expect(await res.text()).not.toContain("secret detail");
});
