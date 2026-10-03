import { vi } from "vitest";

type Handler = (url: URL, init?: RequestInit) => Response | Promise<Response>;

/**
 * Minimal fake internet: DNS answers served as DoH JSON, plus per-URL HTTP
 * handlers. Installed as globalThis.fetch for the current test.
 */
export function fakeNet(opts: {
  dns?: Record<string, { A?: string[]; AAAA?: string[]; TXT?: string[] }>;
  http?: Record<string, Handler>;
}) {
  const types: Record<string, number> = { A: 1, AAAA: 28, TXT: 16 };
  const calls: string[] = [];
  const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    calls.push(url.toString());
    if (url.hostname === "cloudflare-dns.com") {
      const name = url.searchParams.get("name") ?? "";
      const type = (url.searchParams.get("type") ?? "A") as "A" | "AAAA" | "TXT";
      const zone = opts.dns?.[name];
      if (!zone) return Response.json({ Status: 3 });
      const Answer = (zone[type] ?? []).map((data) => ({ name, type: types[type], data }));
      return Response.json({ Status: 0, Answer });
    }
    const handler = opts.http?.[url.toString()];
    if (!handler) throw new TypeError(`fake net: no route for ${url}`);
    return handler(url, init);
  });
  return { calls, restore: () => spy.mockRestore() };
}
