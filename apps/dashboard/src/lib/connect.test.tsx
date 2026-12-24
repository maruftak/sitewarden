import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, test, vi } from "vitest";
import { readConnectionCode } from "@soc/shared";
import type { Site } from "./api.ts";
import { codeFor, useAddSite, useCheckOwnership, useNewSecret, useSecret } from "./connect.ts";

afterEach(() => vi.restoreAllMocks());

const secretKey = `sk_live_${"a".repeat(43)}`;
const site = {
  id: "s1",
  publicKey: `pk_live_${"ab".repeat(12)}`,
  verification: { fileContent: "0123456789abcdef" },
} as Site;

function setup() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  );
  return { qc, wrapper };
}

test("a new site's secret is kept for the tab only, and becomes a connection code", async () => {
  const spy = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async () => Response.json({ site, secretKey }, { status: 201 }));
  const { wrapper } = setup();
  const secret = renderHook(() => useSecret("s1"), { wrapper });
  expect(secret.result.current).toBeNull();
  const add = renderHook(() => useAddSite("o1"), { wrapper });
  await act(() => add.result.current.mutateAsync("shop.example"));
  await waitFor(() => expect(secret.result.current).toBe(secretKey));
  expect(spy).toHaveBeenCalledTimes(1);
  for (const storage of [window.localStorage, window.sessionStorage])
    expect(JSON.stringify(storage)).not.toContain(secretKey);

  const code = codeFor(site, secretKey, "https://in.example.com");
  expect(readConnectionCode(code)).toEqual({
    endpoint: "https://in.example.com",
    siteKey: site.publicKey,
    secretKey,
    verifyToken: "0123456789abcdef",
  });
});

test("a replaced secret takes the place of the old one", async () => {
  const next = `sk_live_${"b".repeat(43)}`;
  vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json({ secretKey: next }));
  const { qc, wrapper } = setup();
  qc.setQueryData(["secret", "s1"], secretKey);
  const secret = renderHook(() => useSecret("s1"), { wrapper });
  expect(secret.result.current).toBe(secretKey);
  const rotate = renderHook(() => useNewSecret("o1", "s1"), { wrapper });
  await act(() => rotate.result.current.mutateAsync());
  await waitFor(() => expect(secret.result.current).toBe(next));
});

test("checking ownership looks everywhere and refreshes the site only when it worked", async () => {
  let body: unknown = { verified: false, reason: "Nothing yet", tried: [] };
  const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json(body));
  const { qc, wrapper } = setup();
  const invalidate = vi.spyOn(qc, "invalidateQueries");
  const done = vi.fn();
  const check = renderHook(() => useCheckOwnership("o1", "s1", done), { wrapper });
  await act(() => check.result.current.mutateAsync());
  expect(spy.mock.calls[0]?.[1]?.body).toBe("{}");
  expect(invalidate).not.toHaveBeenCalled();
  body = { verified: true };
  await act(() => check.result.current.mutateAsync());
  expect(invalidate).toHaveBeenCalledWith({ queryKey: ["sites", "o1"] });
  expect(done).toHaveBeenCalledTimes(1);
});
