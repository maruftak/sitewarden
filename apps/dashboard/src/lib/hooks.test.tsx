import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, test, vi } from "vitest";
import { sessionKey } from "./session.ts";
import { useCanManage, useSite } from "./site.ts";
import { trafficApi, useBreakdown, useLive, useOverview, useTrafficStatus } from "./traffic.ts";

afterEach(() => vi.restoreAllMocks());

function setup(seed?: (qc: QueryClient) => void) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  seed?.(qc);
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  );
  return { wrapper };
}

function respond(body: unknown) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json(body));
}

test("traffic hooks call the site's traffic endpoints", async () => {
  const spy = respond({
    rows: [{ key: "GB", n: 3 }],
    lastEventAt: null,
    sources: [],
    summary: {},
    series: [],
  });
  const { wrapper } = setup();
  const o = renderHook(() => useOverview("o1", "s1", "7d"), { wrapper });
  const b = renderHook(() => useBreakdown("o1", "s1", "24h", "country", "humans", 5), { wrapper });
  const l = renderHook(() => useLive("o1", "s1"), { wrapper });
  const st = renderHook(() => useTrafficStatus("o1", "s1"), { wrapper });
  await waitFor(() => expect(o.result.current.isSuccess && b.result.current.isSuccess).toBe(true));
  await waitFor(() => expect(l.result.current.isSuccess && st.result.current.isSuccess).toBe(true));
  expect(b.result.current.data).toEqual([{ key: "GB", n: 3 }]);
  const urls = spy.mock.calls.map(([u]) => String(u));
  expect(urls).toEqual(
    expect.arrayContaining([
      "/api/orgs/o1/sites/s1/traffic/overview?range=7d",
      "/api/orgs/o1/sites/s1/traffic/breakdown?range=24h&dim=country&audience=humans&limit=5",
      "/api/orgs/o1/sites/s1/traffic/live?limit=100",
      "/api/orgs/o1/sites/s1/traffic/status",
    ]),
  );
});

test("breakdown defaults", async () => {
  const spy = respond({ rows: [] });
  await trafficApi.breakdown("o", "s", "30d", "path");
  expect(String(spy.mock.calls[0]?.[0])).toBe(
    "/api/orgs/o/sites/s/traffic/breakdown?range=30d&dim=path&audience=all&limit=10",
  );
});

test("useSite loads one site; useCanManage follows the role", async () => {
  respond({ site: { id: "s1", domain: "a.example" } });
  const { wrapper } = setup((qc) =>
    qc.setQueryData(sessionKey, {
      memberships: [
        { orgId: "o1", orgName: "A", role: "admin" },
        { orgId: "o2", orgName: "B", role: "viewer" },
      ],
    }),
  );
  const site = renderHook(() => useSite("o1", "s1"), { wrapper });
  await waitFor(() => expect(site.result.current.data).toMatchObject({ domain: "a.example" }));
  expect(renderHook(() => useCanManage("o1"), { wrapper }).result.current).toBe(true);
  expect(renderHook(() => useCanManage("o2"), { wrapper }).result.current).toBe(false);
});
