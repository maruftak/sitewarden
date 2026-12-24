import { applyD1Migrations, env } from "cloudflare:test";

await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);

// Crawler verification and geo enrichment resolve DNS over HTTPS. A test that
// doesn't install its own fetch must never reach the real resolver, so answer
// DoH queries with NXDOMAIN by default. Set as globalThis.fetch (not a spy), so
// it survives the vi.restoreAllMocks() that per-test fetch spies use.
const realFetch = globalThis.fetch;
globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const href = input instanceof Request ? input.url : String(input);
  if (new URL(href).hostname === "cloudflare-dns.com") return Response.json({ Status: 3 });
  return realFetch(input, init);
}) as typeof fetch;
