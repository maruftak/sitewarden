import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, test, vi } from "vitest";
import {
  daysAgo,
  daysUntil,
  reportCsvUrl,
  useDeleteAccount,
  useReport,
  useScanNow,
  useScans,
  useUptime,
  useUsage,
  useWorkspace,
  useWorkspaceActions,
} from "./operations.ts";

afterEach(() => vi.restoreAllMocks());

function setup() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  );
  return { wrapper };
}

function respond(body: unknown) {
  return vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async () =>
      body === null ? new Response(null, { status: 204 }) : Response.json(body),
    );
}

const calls = (spy: ReturnType<typeof respond>) =>
  spy.mock.calls.map(([url, init]) => `${init?.method ?? "GET"} ${String(url)}`);

test("reads hit the site and workspace endpoints", async () => {
  const spy = respond({ org: { id: "o1" }, latest: null, history: [], pending: false });
  const { wrapper } = setup();
  const hooks = [
    renderHook(() => useUptime("o1", "s1", "7d"), { wrapper }),
    renderHook(() => useScans("o1", "s1"), { wrapper }),
    renderHook(() => useReport("o1", "2026-09-01", "2026-09-30"), { wrapper }),
    renderHook(() => useWorkspace("o1"), { wrapper }),
    renderHook(() => useUsage(), { wrapper }),
  ];
  for (const h of hooks) await waitFor(() => expect(h.result.current.isSuccess).toBe(true));
  expect(calls(spy)).toEqual(
    expect.arrayContaining([
      "GET /api/orgs/o1/sites/s1/uptime?range=7d",
      "GET /api/orgs/o1/sites/s1/scans",
      "GET /api/orgs/o1/reports?from=2026-09-01&to=2026-09-30",
      "GET /api/orgs/o1",
      "GET /api/admin/usage",
    ]),
  );
  expect(reportCsvUrl("o1", "a", "b")).toBe("/api/orgs/o1/reports?from=a&to=b&format=csv");
});

test("actions hit the right routes", async () => {
  const spy = respond(null);
  const { wrapper } = setup();
  const scan = renderHook(() => useScanNow("o1", "s1"), { wrapper });
  const ws = renderHook(() => useWorkspaceActions("o1"), { wrapper });
  const account = renderHook(() => useDeleteAccount(), { wrapper });
  await act(async () => {
    await scan.result.current.mutateAsync();
    await ws.result.current.update.mutateAsync({ weeklyReport: false });
    await ws.result.current.remove.mutateAsync("Acme");
    await account.result.current.mutateAsync();
  });
  expect(calls(spy)).toEqual([
    "POST /api/orgs/o1/sites/s1/scans",
    "PATCH /api/orgs/o1",
    "DELETE /api/orgs/o1",
    "DELETE /api/account",
  ]);
});

test("dates", () => {
  const now = Date.UTC(2026, 9, 5, 12);
  expect(daysAgo(0, now)).toBe("2026-10-05");
  expect(daysAgo(29, now)).toBe("2026-09-06");
  expect(daysUntil(now + 3.5 * 86_400_000, now)).toBe(3);
  expect(daysUntil(now - 1, now)).toBe(-1);
});
