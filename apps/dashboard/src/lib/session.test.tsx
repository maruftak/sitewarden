import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, test, vi } from "vitest";
import { api } from "./api.ts";
import { useSession } from "./session.ts";

afterEach(() => vi.restoreAllMocks());

function wrapper({ children }: { children: ReactNode }) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
}

test("401 means signed out, not an error", async () => {
  vi.spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json({ error: "Please sign in" }, { status: 401 }),
  );
  const { result } = renderHook(() => useSession(), { wrapper });
  await waitFor(() => expect(result.current.isSuccess).toBe(true));
  expect(result.current.data).toBeNull();
});

test("a session primes the CSRF token for later writes", async () => {
  const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json({
      user: {},
      mfa: { enrolled: false, verified: true },
      csrfToken: "abc",
      memberships: [],
    }),
  );
  const { result } = renderHook(() => useSession(), { wrapper });
  await waitFor(() => expect(result.current.isSuccess).toBe(true));
  spy.mockResolvedValue(Response.json({}));
  await api("/orgs", { body: { name: "x" } });
  const [, init] = spy.mock.calls.at(-1) ?? [];
  expect((init?.headers as Record<string, string>)["x-csrf-token"]).toBe("abc");
});

test("server failures surface as errors", async () => {
  vi.spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json({ error: "boom" }, { status: 500 }),
  );
  const { result } = renderHook(() => useSession(), { wrapper });
  await waitFor(() => expect(result.current.isError).toBe(true));
});
