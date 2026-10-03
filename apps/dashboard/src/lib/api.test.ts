import { afterEach, describe, expect, test, vi } from "vitest";
import { accountApi, api, ApiError, setCsrfToken } from "./api.ts";

afterEach(() => {
  vi.restoreAllMocks();
  setCsrfToken(null);
});

function mockFetch(res: Response) {
  return vi.spyOn(globalThis, "fetch").mockResolvedValue(res);
}

describe("api", () => {
  test("sends the CSRF token on unsafe methods only", async () => {
    setCsrfToken("tok");
    const spy = mockFetch(Response.json({ ok: true }));
    await api("/orgs", { body: { name: "x" } });
    await api("/session");
    const [, post] = spy.mock.calls[0] ?? [];
    const [, get] = spy.mock.calls[1] ?? [];
    expect((post?.headers as Record<string, string>)["x-csrf-token"]).toBe("tok");
    expect((get?.headers as Record<string, string>)["x-csrf-token"]).toBeUndefined();
    expect(post?.credentials).toBe("same-origin");
  });

  test("turns error bodies into ApiError with code", async () => {
    mockFetch(Response.json({ error: "Confirm it's you", code: "mfa_required" }, { status: 403 }));
    const err = await api("/orgs/x/sites").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 403, code: "mfa_required", message: "Confirm it's you" });
  });

  test("204 resolves to null", async () => {
    mockFetch(new Response(null, { status: 204 }));
    expect(await api("/x", { method: "DELETE" })).toBeNull();
  });
});

describe("accountApi", () => {
  test.each([
    ["providers", () => accountApi.providers(), "/api/session/providers", "GET", undefined],
    [
      "skipPasskeyPrompt",
      () => accountApi.skipPasskeyPrompt(),
      "/api/session/passkey-prompt",
      "POST",
      {},
    ],
    [
      "makeBackupCodes",
      () => accountApi.makeBackupCodes(),
      "/api/account/backup-codes",
      "POST",
      {},
    ],
    [
      "recover",
      () => accountApi.recover("ABCDE-12345"),
      "/api/account/recover",
      "POST",
      { code: "ABCDE-12345" },
    ],
  ] as const)("%s calls the right endpoint", async (_name, run, path, method, body) => {
    setCsrfToken("tok");
    const spy = mockFetch(Response.json({}));
    await run();
    const [url, init] = spy.mock.calls[0] ?? [];
    expect(url).toBe(path);
    expect(init?.method).toBe(method);
    expect(init?.body === undefined ? undefined : JSON.parse(String(init.body))).toEqual(body);
  });
});
