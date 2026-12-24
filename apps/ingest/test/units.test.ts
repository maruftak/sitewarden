import { describe, expect, test } from "vitest";
import { constantTimeEqual } from "../src/lib/crypto.ts";
import {
  beaconLimit,
  IP_LIMIT,
  KEY_LIMIT,
  memoryLimit,
  resetMemoryLimits,
  signedLimit,
} from "../src/lib/limits.ts";
import { eventFields, isPageLoad, pathOnly, referrerHost, statusClass } from "../src/lib/points.ts";
import { verifySignature } from "../src/lib/signature.ts";
import { eventTime, MAX_EVENT_AGE_MS } from "../src/monitor/events.ts";
import { testEnv } from "./harness.ts";

describe("in-isolate fallback limiter", () => {
  test("sliding window", () => {
    resetMemoryLimits();
    expect([1, 2, 3].map(() => memoryLimit("k", 2, 1000, 0))).toEqual([true, true, false]);
    expect(memoryLimit("k", 2, 1000, 1001)).toBe(true);
  });

  test("forgets the oldest key past 5,000 tracked keys", () => {
    resetMemoryLimits();
    expect(memoryLimit("first", 1, 60_000, 0)).toBe(true);
    expect(memoryLimit("first", 1, 60_000, 0)).toBe(false);
    for (let i = 0; i < 5_000; i++) memoryLimit(`k${i}`, 1, 60_000, 0);
    expect(memoryLimit("first", 1, 60_000, 0)).toBe(true);
  });

  test("used when no binding is configured: IP first, then key", async () => {
    resetMemoryLimits();
    const e = testEnv({ LIMIT_IP: undefined, LIMIT_KEY: undefined });
    for (let i = 0; i < IP_LIMIT.limit; i++) expect(await beaconLimit(e, "ip1", "pk")).toBe(0);
    expect(await beaconLimit(e, "ip1", "pk")).toBe(10);
    resetMemoryLimits();
    for (let i = 0; i < KEY_LIMIT.limit; i++) await beaconLimit(e, `ip-${i}`, "pk2");
    expect(await beaconLimit(e, "fresh-ip", "pk2")).toBe(60);
    // A flood of beacons for a public key leaves the site's signed calls alone.
    expect(await signedLimit(e, "events", "pk2")).toBe(0);
  });
});

describe("event times", () => {
  const now = 1_800_000_000_000;
  const MIN = 60_000;
  test.each([
    ["right clock, held back 4 minutes", now - 4 * MIN, now, now - 4 * MIN],
    ["clock 3 minutes fast", now + 2 * MIN, now + 3 * MIN, now - MIN],
    ["clock 3 minutes slow", now - 4 * MIN, now - 3 * MIN, now - MIN],
    ["never in the future", now + MIN, now, now],
    ["never older than a connector waits", now - 60 * MIN, now, now - MAX_EVENT_AGE_MS],
  ])("%s", (_label, ts, sentAt, expected) => {
    expect(eventTime(ts, sentAt, now)).toBe(expected);
  });
});

describe("pages served, for sites without the snippet", () => {
  const seen = (over: Record<string, unknown>) =>
    isPageLoad({ type: "request", ts: 0, ip: "81.2.69.1", ...over } as never);

  test.each([
    ["a page", { path: "/menu?table=4", status: 200, contentType: "text/html" }],
    ["a page the browser already had", { path: "/", status: 304 }],
    ["a page from a log, which has no media type", { path: "/about", status: 200 }],
    ["a page called like a script", { path: "/index.php", method: "get", status: 200 }],
    ["a dot in an address", { path: "/blog/version-2.0", status: 200 }],
  ])("%s counts", (_label, over) => expect(seen(over)).toBe(true));

  test.each([
    ["a stylesheet", { path: "/app.css", status: 200 }],
    ["a photo with a size", { path: "/a.JPG?w=600", status: 200 }],
    ["an answer for a script", { path: "/api/menu", status: 200, contentType: "application/json" }],
    ["a page that isn't there", { path: "/nope", status: 404, contentType: "text/html" }],
    ["a redirect", { path: "/old", status: 301 }],
    ["a form being sent", { path: "/contact", method: "POST", status: 200 }],
    ["the owner's own admin screens", { path: "/wp-admin/edit.php", status: 200 }],
    ["a failed login", { type: "auth.login.failure", path: "/", status: 200 }],
  ])("%s doesn't", (_label, over) => expect(seen(over)).toBe(false));
});

describe("point helpers", () => {
  test.each([
    ["/a?b=1", "/a"],
    ["/a#frag", "/a"],
    ["", "/"],
    [undefined, "/"],
    ["?only=query", "/"],
  ])("pathOnly(%j) -> %s", (input, out) => expect(pathOnly(input)).toBe(out));

  test("statusClass", () => {
    expect(statusClass(503)).toBe("5xx");
    expect(statusClass(undefined)).toBe("");
  });

  test("referrerHost", () => {
    expect(referrerHost(undefined, "a.example")).toBe("");
    expect(referrerHost("https://a.example/x", "a.example")).toBe("");
    expect(referrerHost("https://news.example/x", "a.example")).toBe("news.example");
  });

  test("events without optional fields", () => {
    const f = eventFields("a.example", { type: "app.error", ts: 1, ip: "x" }, "sdk", {
      bot: "automation",
      visitorHash: "",
    });
    expect(f).toMatchObject({ path: "/", country: "", asn: "", device: "unknown", method: "" });
    expect([f.count, f.durationMs, f.bytes, f.status]).toEqual([1, 0, 0, 0]);
  });
});

test("constantTimeEqual", () => {
  expect(constantTimeEqual("abc", "abc")).toBe(true);
  expect(constantTimeEqual("abc", "abd")).toBe(false);
  expect(constantTimeEqual("abc", "ab")).toBe(false);
});

test("signature check rejects a non-numeric timestamp", async () => {
  expect(await verifySignature("k", "12ab", "a".repeat(64), "", Date.now())).toEqual({
    ok: false,
    reason: "stale",
  });
});
