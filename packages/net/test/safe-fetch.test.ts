import { afterEach, expect, test, vi } from "vitest";
import { safeFetch, UnsafeTargetError } from "../src/safe-fetch.ts";
import { fakeNet } from "./fake-net.ts";

afterEach(() => vi.restoreAllMocks());

const PUBLIC = { A: ["93.184.215.14"] };

test("fetches a public https URL", async () => {
  fakeNet({
    dns: { "example.com": PUBLIC },
    http: { "https://example.com/": () => new Response("hi") },
  });
  const res = await safeFetch("https://example.com/");
  expect(res).toMatchObject({ status: 200, body: "hi", truncated: false });
});

test.each([["127.0.0.1"], ["169.254.169.254"], ["10.1.2.3"]])(
  "refuses a domain resolving to %s",
  async (ip) => {
    const net = fakeNet({ dns: { "evil.example.com": { A: [ip] } } });
    await expect(safeFetch("https://evil.example.com/")).rejects.toBeInstanceOf(UnsafeTargetError);
    expect(net.calls.some((c) => c.startsWith("https://evil.example.com"))).toBe(false);
  },
);

test("refuses when any one answer is private", async () => {
  fakeNet({ dns: { "mixed.example.com": { A: ["93.184.215.14"], AAAA: ["::1"] } } });
  await expect(safeFetch("https://mixed.example.com/")).rejects.toThrow("private");
});

test.each(["http://example.com/", "https://example.com:8443/", "https://u:p@example.com/"])(
  "refuses non-plain https URL %s",
  async (url) => {
    fakeNet({ dns: { "example.com": PUBLIC } });
    await expect(safeFetch(url)).rejects.toBeInstanceOf(UnsafeTargetError);
  },
);

test("follows redirects to the www twin", async () => {
  fakeNet({
    dns: { "example.com": PUBLIC, "www.example.com": PUBLIC },
    http: {
      "https://example.com/": () =>
        new Response(null, { status: 301, headers: { location: "https://www.example.com/" } }),
      "https://www.example.com/": () => new Response("ok"),
    },
  });
  expect((await safeFetch("https://example.com/")).body).toBe("ok");
});

test("refuses redirects to other hosts", async () => {
  fakeNet({
    dns: { "example.com": PUBLIC },
    http: {
      "https://example.com/": () =>
        new Response(null, {
          status: 302,
          headers: { location: "http://169.254.169.254/latest/meta-data/" },
        }),
    },
  });
  await expect(safeFetch("https://example.com/")).rejects.toBeInstanceOf(UnsafeTargetError);
});

test("refuses redirect loops", async () => {
  fakeNet({
    dns: { "example.com": PUBLIC },
    http: {
      "https://example.com/": () => new Response(null, { status: 302, headers: { location: "/" } }),
    },
  });
  await expect(safeFetch("https://example.com/")).rejects.toThrow("Too many redirects");
});

test("caps the body size", async () => {
  fakeNet({
    dns: { "example.com": PUBLIC },
    http: { "https://example.com/": () => new Response("x".repeat(5000)) },
  });
  const res = await safeFetch("https://example.com/", { maxBytes: 1000 });
  expect(res.body.length).toBe(1000);
  expect(res.truncated).toBe(true);
});

test("a redirect without Location is refused", async () => {
  fakeNet({
    dns: { "example.com": PUBLIC },
    http: { "https://example.com/": () => new Response(null, { status: 302 }) },
  });
  await expect(safeFetch("https://example.com/")).rejects.toThrow("Redirect without location");
});

test("a host with no addresses is refused", async () => {
  fakeNet({ dns: { "empty.example.com": {} } });
  await expect(safeFetch("https://empty.example.com/")).rejects.toBeInstanceOf(UnsafeTargetError);
});

test("a body that fits is returned whole across chunks", async () => {
  fakeNet({
    dns: { "example.com": PUBLIC },
    http: {
      "https://example.com/": () =>
        new Response(
          new ReadableStream({
            start(c) {
              c.enqueue(new TextEncoder().encode("ab"));
              c.enqueue(new TextEncoder().encode("cd"));
              c.close();
            },
          }),
        ),
    },
  });
  expect(await safeFetch("https://example.com/", { maxBytes: 4 })).toMatchObject({
    body: "abcd",
    truncated: false,
  });
});

test("an empty body is fine", async () => {
  fakeNet({
    dns: { "example.com": PUBLIC },
    http: { "https://example.com/": () => new Response(null, { status: 204 }) },
  });
  expect(await safeFetch("https://example.com/")).toMatchObject({ status: 204, body: "" });
});

test("POST sends the body and never follows a redirect", async () => {
  let seen: { method: string; body: string; ct: string | null } | null = null;
  fakeNet({
    dns: { "hooks.example.com": PUBLIC },
    http: {
      "https://hooks.example.com/in": async (_url, init) => {
        const req = new Request("https://x", init);
        seen = { method: req.method, body: await req.text(), ct: req.headers.get("content-type") };
        return new Response(null, {
          status: 307,
          headers: { location: "https://hooks.example.com/elsewhere" },
        });
      },
    },
  });
  const res = await safeFetch("https://hooks.example.com/in", {
    method: "POST",
    body: '{"a":1}',
    headers: { "content-type": "application/json" },
  });
  expect(res.status).toBe(307);
  expect(seen).toEqual({ method: "POST", body: '{"a":1}', ct: "application/json" });
});

test("plain http only when allowed; redirects can be read instead of followed", async () => {
  fakeNet({
    dns: { "example.com": PUBLIC },
    http: {
      "http://example.com/": () =>
        new Response(null, { status: 301, headers: { location: "https://example.com/" } }),
      "https://example.com/": () => new Response("secure"),
    },
  });
  await expect(safeFetch("http://example.com/")).rejects.toBeInstanceOf(UnsafeTargetError);
  const first = await safeFetch("http://example.com/", {
    allowHttp: true,
    followRedirects: false,
  });
  expect(first.status).toBe(301);
  expect(first.headers.get("location")).toBe("https://example.com/");
  const followed = await safeFetch("http://example.com/", { allowHttp: true });
  expect(followed.body).toBe("secure");
  expect(followed.elapsedMs).toBeGreaterThanOrEqual(0);
  // Still no ports, credentials or private addresses.
  await expect(safeFetch("http://example.com:8080/", { allowHttp: true })).rejects.toBeInstanceOf(
    UnsafeTargetError,
  );
});
