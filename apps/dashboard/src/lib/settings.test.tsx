import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, test, vi } from "vitest";
import {
  minutesToTime,
  pendingInvite,
  rememberInvite,
  timeToMinutes,
  timeZones,
  useChannelActions,
  useChannels,
  useInvitations,
  useMembers,
  useTeamActions,
} from "./settings.ts";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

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

describe("time helpers", () => {
  test("minutes after midnight round-trip through HH:MM", () => {
    expect(minutesToTime(22 * 60 + 5)).toBe("22:05");
    expect(minutesToTime(0)).toBe("00:00");
    expect(minutesToTime(null)).toBe("");
    expect(timeToMinutes("07:30")).toBe(450);
    expect(timeToMinutes("24:00")).toBeNull();
    expect(timeToMinutes("7:30")).toBeNull();
  });

  test("time zones start with UTC and fall back to it", () => {
    const zones = timeZones();
    expect(zones[0]).toBe("UTC");
    expect(zones.filter((z) => z === "UTC")).toHaveLength(1);
    vi.spyOn(
      Intl as { supportedValuesOf: (k: string) => string[] },
      "supportedValuesOf",
    ).mockImplementation(() => {
      throw new Error("unsupported");
    });
    expect(timeZones()).toEqual(["UTC"]);
  });
});

describe("pending invitation", () => {
  test("is remembered for the tab and cleared", () => {
    rememberInvite("tok");
    expect(pendingInvite()).toBe("tok");
    rememberInvite(null);
    expect(pendingInvite()).toBeNull();
  });

  test("blocked storage just forgets", () => {
    const blocked = () => {
      throw new Error("blocked");
    };
    vi.stubGlobal("sessionStorage", { getItem: blocked, setItem: blocked, removeItem: blocked });
    expect(() => rememberInvite("tok")).not.toThrow();
    expect(pendingInvite()).toBeNull();
  });
});

describe("hooks", () => {
  test("channels, members and invitations read the org's endpoints", async () => {
    const spy = respond({ channels: [], telegram: false, members: [], invitations: [] });
    const { wrapper } = setup();
    const ch = renderHook(() => useChannels("o1"), { wrapper });
    const m = renderHook(() => useMembers("o1"), { wrapper });
    const inv = renderHook(() => useInvitations("o1", true), { wrapper });
    const off = renderHook(() => useInvitations("o2", false), { wrapper });
    await waitFor(() =>
      expect(ch.result.current.isSuccess && m.result.current.isSuccess).toBe(true),
    );
    await waitFor(() => expect(inv.result.current.isSuccess).toBe(true));
    expect(off.result.current.fetchStatus).toBe("idle");
    expect(calls(spy)).toEqual(
      expect.arrayContaining([
        "GET /api/orgs/o1/channels",
        "GET /api/orgs/o1/members",
        "GET /api/orgs/o1/invitations",
      ]),
    );
  });

  test("channel actions hit the right routes", async () => {
    const spy = respond({ channel: { id: "c1" } });
    const { wrapper } = setup();
    const { result } = renderHook(() => useChannelActions("o1"), { wrapper });
    await act(async () => {
      await result.current.create.mutateAsync({ type: "email", config: { to: "a@b.c" } });
      await result.current.verify.mutateAsync({ channelId: "c1", code: "123456" });
      await result.current.resend.mutateAsync("c1");
      await result.current.test.mutateAsync("c1");
      await result.current.update.mutateAsync({ channelId: "c1", routing: { digest: false } });
      await result.current.remove.mutateAsync("c1");
    });
    expect(calls(spy)).toEqual([
      "POST /api/orgs/o1/channels",
      "POST /api/orgs/o1/channels/c1/verify",
      "POST /api/orgs/o1/channels/c1/resend",
      "POST /api/orgs/o1/channels/c1/test",
      "PATCH /api/orgs/o1/channels/c1",
      "DELETE /api/orgs/o1/channels/c1",
    ]);
  });

  test("team actions hit the right routes", async () => {
    const spy = respond(null);
    const { wrapper } = setup();
    const { result } = renderHook(() => useTeamActions("o1"), { wrapper });
    await act(async () => {
      await result.current.invite.mutateAsync({ email: "a@b.c", role: "viewer" });
      await result.current.revoke.mutateAsync("i1");
      await result.current.setRole.mutateAsync({ userId: "u1", role: "admin" });
      await result.current.remove.mutateAsync("u1");
    });
    expect(calls(spy)).toEqual([
      "POST /api/orgs/o1/invitations",
      "DELETE /api/orgs/o1/invitations/i1",
      "PATCH /api/orgs/o1/members/u1",
      "DELETE /api/orgs/o1/members/u1",
    ]);
  });
});
