import { afterEach, describe, expect, test, vi } from "vitest";
import { autofillAvailable, passkeysSupported, startPasskeyAutofill } from "./passkeys.ts";

const g = globalThis as { PublicKeyCredential?: unknown };

afterEach(() => {
  delete g.PublicKeyCredential;
  vi.restoreAllMocks();
});

function withPkc(statics: Record<string, unknown> = {}) {
  g.PublicKeyCredential = statics;
  if (!navigator.credentials) {
    Object.defineProperty(navigator, "credentials", {
      value: { get: vi.fn(), create: vi.fn() },
      configurable: true,
    });
  }
}

describe("passkey support", () => {
  test("no WebAuthn means no passkeys and no autofill", async () => {
    expect(passkeysSupported()).toBe(false);
    expect(await autofillAvailable()).toBe(false);
  });

  test("WebAuthn without conditional mediation: passkeys yes, autofill no", async () => {
    withPkc();
    expect(passkeysSupported()).toBe(true);
    expect(await autofillAvailable()).toBe(false);
  });

  test("conditional mediation reported by the browser", async () => {
    withPkc({ isConditionalMediationAvailable: () => Promise.resolve(true) });
    expect(await autofillAvailable()).toBe(true);
  });

  test("a throwing capability check means no autofill", async () => {
    withPkc({ isConditionalMediationAvailable: () => Promise.reject(new Error("x")) });
    expect(await autofillAvailable()).toBe(false);
  });
});

describe("autofill sign-in", () => {
  test("not started when autofill is unavailable", async () => {
    const signIn = vi.fn();
    expect(await startPasskeyAutofill(signIn)).toBe(false);
    expect(signIn).not.toHaveBeenCalled();
  });

  test("asks for autofill mediation and reports success", async () => {
    withPkc({ isConditionalMediationAvailable: () => Promise.resolve(true) });
    const signIn = vi.fn().mockResolvedValue({ data: {}, error: null });
    expect(await startPasskeyAutofill(signIn)).toBe(true);
    expect(signIn).toHaveBeenCalledWith({ autoFill: true });
  });

  test.each([
    ["aborted", { error: { code: "ERROR_CEREMONY_ABORTED", status: 400 } }],
    ["no result", undefined],
  ])("%s stays silent", async (_l, result) => {
    withPkc({ isConditionalMediationAvailable: () => Promise.resolve(true) });
    expect(await startPasskeyAutofill(vi.fn().mockResolvedValue(result))).toBe(false);
  });

  test("a thrown error stays silent", async () => {
    withPkc({ isConditionalMediationAvailable: () => Promise.resolve(true) });
    expect(await startPasskeyAutofill(vi.fn().mockRejectedValue(new Error("x")))).toBe(false);
  });
});
