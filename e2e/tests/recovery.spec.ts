/**
 * "Lost your phone?" recovery: a backup code passes step-up, the owner is
 * emailed, a new authenticator replaces the old one, and the old code set dies.
 */
import { expect, test, type Page } from "@playwright/test";
import * as OTPAuth from "otpauth";
import {
  expectAccessible,
  lastMail,
  magicLink,
  readBackupCodes,
  skipPasskeyPrompt,
  useOwnIp,
} from "../helpers.ts";

async function scanTotp(page: Page): Promise<OTPAuth.TOTP> {
  await expect(page.getByRole("heading", { name: "Scan this code" })).toBeVisible();
  const secret = (await page.locator("code").first().textContent())?.trim() ?? "";
  expect(secret).toMatch(/^[A-Z2-7]+=*$/);
  const totp = new OTPAuth.TOTP({ secret: OTPAuth.Secret.fromBase32(secret) });
  await page.getByLabel("Enter the 6-digit code it shows").fill(totp.generate());
  await page.getByRole("button", { name: "Turn on two-factor" }).click();
  return totp;
}

test("lost phone: backup code, owner notified, new authenticator, old codes revoked", async ({
  page,
}, info) => {
  await useOwnIp(page, 2, info.project.name);
  const email = `recover-${info.project.name}-${Date.now()}@example.com`;

  // Sign up, create a workspace, turn on an authenticator app, keep the codes.
  await magicLink(page, email);
  await skipPasskeyPrompt(page);
  await page.getByLabel("Organisation name").fill("Recovery Co");
  await page.getByRole("button", { name: "Create workspace" }).click();
  await page.getByRole("button", { name: "Set up an authenticator app" }).click();
  await scanTotp(page);
  const codes = await readBackupCodes(page);
  await page.getByRole("button", { name: "I've saved them, continue" }).click();
  await expect(page.getByRole("heading", { name: "Add your first website" })).toBeVisible();

  // Phone lost. New sign-in, step-up with a backup code (typed in lower case).
  await page.context().clearCookies();
  await magicLink(page, email);
  await expect(page.getByRole("heading", { name: "Confirm it's you" })).toBeVisible();
  await page.getByRole("button", { name: "Lost your phone? Use a backup code" }).click();
  await page.getByLabel("Backup code").fill((codes[0] ?? "").toLowerCase());
  await page.getByRole("button", { name: "Use backup code" }).click();

  await expect(page.getByRole("heading", { name: "Set up a new second step" })).toBeVisible();
  await expectAccessible(page);

  // Sole owner, so the notice goes to the user.
  const notice = await lastMail(page, email);
  expect(notice.subject).toBe("You used a backup code to sign in");
  expect(notice.text).toContain("one-time backup code");

  // Replace the authenticator; a fresh set of codes replaces the old one.
  await page.getByRole("button", { name: "Set up a new authenticator app" }).click();
  await scanTotp(page);
  const fresh = await readBackupCodes(page);
  expect(fresh.some((c) => codes.includes(c))).toBe(false);
  await page.getByRole("button", { name: "I've saved them, continue" }).click();
  await skipPasskeyPrompt(page);
  await expect(page.getByRole("heading", { name: "Add your first website" })).toBeVisible();

  // An unused code from the old set no longer works.
  await page.context().clearCookies();
  await magicLink(page, email);
  await page.getByRole("button", { name: "Lost your phone? Use a backup code" }).click();
  await page.getByLabel("Backup code").fill(codes[1] ?? "");
  await page.getByRole("button", { name: "Use backup code" }).click();
  await expect(page.getByText("That backup code didn't work. Each code works once.")).toBeVisible();
});
