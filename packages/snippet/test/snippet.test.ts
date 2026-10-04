import { gzipSync } from "node:zlib";
import { describe, expect, test, vi } from "vitest";
import { buildSnippet, SNIPPET_MAX_GZIP } from "../src/build-lib.ts";
import { payload, send, start, type SnippetWindow } from "../src/snippet.ts";

function fakeWindow(over: Partial<{ sendBeacon: unknown; fetch: unknown; path: string }> = {}) {
  const listeners: Record<string, () => void> = {};
  const loc = { pathname: over.path ?? "/menu", search: "?t=4" };
  const w = {
    document: { referrer: "https://www.google.com/" },
    location: loc,
    navigator: {
      language: "en-GB",
      webdriver: false,
      plugins: { length: 3 },
      sendBeacon: over.sendBeacon ?? vi.fn(() => true),
    },
    screen: { width: 390, height: 844 },
    history: { pushState: vi.fn() },
    addEventListener: (type: string, fn: () => void) => (listeners[type] = fn),
    fetch: over.fetch,
  } as unknown as SnippetWindow;
  return {
    w,
    loc,
    listeners,
    beacon: w.navigator.sendBeacon as unknown as ReturnType<typeof vi.fn>,
  };
}

const script = (attrs: Record<string, string>) =>
  ({ getAttribute: (n: string) => attrs[n] ?? null }) as unknown as HTMLScriptElement;

async function sentBody(beacon: ReturnType<typeof vi.fn>, call = 0): Promise<unknown> {
  const blob = beacon.mock.calls[call]?.[1] as Blob;
  expect(blob.type).toBe("text/plain");
  return JSON.parse(await blob.text());
}

describe("snippet", () => {
  test("sends one beacon with the page view fields", async () => {
    const { w, beacon } = fakeWindow();
    expect(
      start(w, script({ "data-site": "pk_live_x", "data-endpoint": "https://in.test/v1/collect" })),
    ).toBe(true);
    expect(beacon).toHaveBeenCalledTimes(1);
    expect(beacon.mock.calls[0]?.[0]).toBe("https://in.test/v1/collect");
    expect(await sentBody(beacon)).toMatchObject({
      k: "pk_live_x",
      p: "/menu?t=4",
      r: "https://www.google.com/",
      sw: 390,
      sh: 844,
      l: "en-GB",
      wd: false,
      pl: 3,
    });
  });

  test("single-page-app navigations send once per new path", async () => {
    const { w, loc, listeners, beacon } = fakeWindow();
    start(w, script({ "data-site": "k", "data-endpoint": "https://in.test/v1/collect" }));
    w.history.pushState({}, "", "/same");
    expect(beacon).toHaveBeenCalledTimes(1);
    loc.pathname = "/booking";
    w.history.pushState({}, "", "/booking");
    loc.pathname = "/menu";
    listeners.popstate?.();
    expect(beacon).toHaveBeenCalledTimes(3);
    expect(((await sentBody(beacon, 1)) as { p: string }).p).toBe("/booking?t=4");
  });

  test("does nothing without a key or endpoint", () => {
    const { w, beacon } = fakeWindow();
    expect(start(w, script({ "data-site": "k" }))).toBe(false);
    expect(start(w, script({ "data-endpoint": "https://in.test" }))).toBe(false);
    expect(start(w, null)).toBe(false);
    expect(beacon).not.toHaveBeenCalled();
  });

  test("falls back to fetch when sendBeacon refuses or is missing", () => {
    const fetchFn = vi.fn(() => Promise.reject(new Error("offline")));
    const { w } = fakeWindow({ sendBeacon: vi.fn(() => false), fetch: fetchFn });
    send(w, "https://in.test/v1/collect", "k");
    expect(fetchFn).toHaveBeenCalledWith(
      "https://in.test/v1/collect",
      expect.objectContaining({ method: "POST", keepalive: true, mode: "no-cors" }),
    );
    const noBeacon = fakeWindow({ sendBeacon: undefined, fetch: fetchFn });
    (noBeacon.w.navigator as { sendBeacon?: unknown }).sendBeacon = undefined;
    send(noBeacon.w, "https://in.test/v1/collect", "k");
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });

  test("never throws into the host page", () => {
    const { w } = fakeWindow({
      sendBeacon: () => {
        throw new Error("boom");
      },
    });
    expect(() => send(w, "https://in.test", "k")).not.toThrow();
    const broken = { ...w, history: null } as unknown as SnippetWindow;
    expect(start(broken, script({ "data-site": "k", "data-endpoint": "e" }))).toBe(false);
  });

  test("headless browsers report webdriver", () => {
    const { w } = fakeWindow();
    (w.navigator as { webdriver: boolean }).webdriver = true;
    (w.navigator as { plugins?: unknown }).plugins = undefined;
    expect(payload(w, "k")).toMatchObject({ wd: true, pl: 0 });
  });

  test("timezone failures are tolerated", () => {
    const spy = vi.spyOn(Intl, "DateTimeFormat").mockImplementation(() => {
      throw new Error("no intl");
    });
    expect(payload(fakeWindow().w, "k").tz).toBeUndefined();
    spy.mockRestore();
  });
});

describe("built file", () => {
  test("is under 5 KB gzipped and touches no storage", async () => {
    const code = await buildSnippet("https://in.example/v1/collect");
    expect(gzipSync(code).length).toBeLessThan(SNIPPET_MAX_GZIP);
    for (const banned of ["cookie", "localStorage", "sessionStorage", "indexedDB", "eval("]) {
      expect(code).not.toContain(banned);
    }
    expect(code).toContain("https://in.example/v1/collect");
  });
});
