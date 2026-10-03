import { expect, test } from "vitest";
import { loginErrorMessage } from "./login-errors.ts";

test("known OAuth errors get specific advice", () => {
  expect(loginErrorMessage("email_not_verified")).toContain("hasn't verified");
  expect(loginErrorMessage("account_not_linked")).toContain("already has an account");
});

test("unknown codes get a safe generic message, never the raw code", () => {
  const msg = loginErrorMessage("<script>alert(1)</script>");
  expect(msg).toBe("We couldn't sign you in with that provider. Please try again.");
});

test("no code, no message", () => {
  expect(loginErrorMessage(null)).toBeNull();
  expect(loginErrorMessage("")).toBeNull();
});
