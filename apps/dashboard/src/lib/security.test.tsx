import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, test, vi } from "vitest";
import { setCsrfToken } from "./api.ts";
import { RULES_BRIEF } from "./rules-brief.ts";
import {
  isIp,
  useAttacker,
  useIncident,
  useLists,
  useLogins,
  useOrgIncidents,
  useRules,
  useSecurityActions,
  useSiteIncidents,
} from "./security.ts";

afterEach(() => {
  vi.restoreAllMocks();
  setCsrfToken(null);
});

function wrapper({ children }: { children: ReactNode }) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
}

function fake() {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
    const u = String(url);
    if (u.endsWith("/incidents") || u.includes("/incidents?"))
      return Response.json({ incidents: [{ id: "i1" }] });
    if (u.includes("/lists")) return Response.json({ entries: [{ id: "l1" }] });
    if (u.includes("/rules")) return Response.json({ rules: [{ id: "AUTH-001" }] });
    return Response.json({ ok: true });
  });
}

test("read hooks hit the right endpoints and unwrap lists", async () => {
  const spy = fake();
  const hooks = [
    renderHook(() => useOrgIncidents("o"), { wrapper }),
    renderHook(() => useSiteIncidents("o", "s", "all"), { wrapper }),
    renderHook(() => useIncident("o", "s", "i1"), { wrapper }),
    renderHook(() => useAttacker("o", "2001:db8::1"), { wrapper }),
    renderHook(() => useLogins("o", "s", "7d"), { wrapper }),
    renderHook(() => useLists("o", "s"), { wrapper }),
    renderHook(() => useRules("o", "s"), { wrapper }),
  ];
  for (const h of hooks) await waitFor(() => expect(h.result.current.isSuccess).toBe(true));
  expect(hooks[0]?.result.current.data).toEqual([{ id: "i1" }]);
  expect(hooks[5]?.result.current.data).toEqual([{ id: "l1" }]);
  expect(hooks[6]?.result.current.data).toEqual([{ id: "AUTH-001" }]);
  const urls = spy.mock.calls.map(([u]) => String(u));
  expect(urls).toEqual(
    expect.arrayContaining([
      "/api/orgs/o/incidents",
      "/api/orgs/o/sites/s/incidents?status=all",
      "/api/orgs/o/sites/s/incidents/i1",
      "/api/orgs/o/attackers/2001%3Adb8%3A%3A1",
      "/api/orgs/o/sites/s/logins?range=7d",
      "/api/orgs/o/sites/s/lists",
      "/api/orgs/o/sites/s/rules",
    ]),
  );
});

test("actions post to the right endpoints", async () => {
  setCsrfToken("t");
  const spy = fake();
  const { result } = renderHook(() => useSecurityActions("o", "s"), { wrapper });
  await act(async () => {
    await result.current.setStatus.mutateAsync({ incidentId: "i1", status: "resolved" });
    await result.current.falsePositive.mutateAsync({ incidentId: "i1", allowlist: true });
    await result.current.addList.mutateAsync({
      kind: "block",
      match: "ip",
      value: "203.0.113.1",
      expires: "24h",
    });
    await result.current.removeList.mutateAsync("l1");
    await result.current.putRule.mutateAsync({
      ruleId: "AUTH-001",
      enabled: false,
      params: { count: 5 },
    });
  });
  const calls = spy.mock.calls.map(
    ([u, init]) => `${init?.method ?? "GET"} ${String(u)} ${init?.body ?? ""}`,
  );
  expect(calls).toEqual(
    expect.arrayContaining([
      'POST /api/orgs/o/sites/s/incidents/i1/status {"status":"resolved"}',
      'POST /api/orgs/o/sites/s/incidents/i1/false-positive {"allowlist":true}',
      'POST /api/orgs/o/sites/s/lists {"kind":"block","match":"ip","value":"203.0.113.1","expires":"24h"}',
      "DELETE /api/orgs/o/sites/s/lists/l1 ",
      'PUT /api/orgs/o/sites/s/rules/AUTH-001 {"enabled":false,"params":{"count":5}}',
    ]),
  );
});

test("helpers", () => {
  expect(isIp("203.0.113.7")).toBe(true);
  expect(isIp("2001:db8::1")).toBe(true);
  expect(isIp("site")).toBe(false);
  expect(isIp("account:abc")).toBe(false);
  expect(RULES_BRIEF["AUTH-002"]).toMatchObject({ name: "Credential stuffing", stage: "attempt" });
});
