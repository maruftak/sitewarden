/**
 * M1 acceptance: sign up -> create org -> enrol 2FA -> add site -> verify,
 * end to end in a real browser against the real API Worker. Also proves
 * attacker-style text renders inert and key pages pass axe.
 */
import { expect, test } from "@playwright/test";
import * as OTPAuth from "otpauth";
import { readConnectionCode } from "@soc/shared";
import {
  expectAccessible,
  magicLink,
  MOCK,
  readBackupCodes,
  readCode,
  skipPasskeyPrompt,
} from "../helpers.ts";

const XSS = `<img src=x onerror="window.__xss=1">Café "Bistro"`;

test("new owner signs up, secures the account, adds and verifies a site", async ({
  page,
}, info) => {
  const email = `owner-${info.project.name}-${Date.now()}@example.com`;
  const domain = `site-${info.project.name}-${Date.now()}.example.com`;
  page.on("dialog", (d) => void d.dismiss());

  await page.goto("/login");
  await expectAccessible(page);

  await magicLink(page, email);
  await skipPasskeyPrompt(page);
  await expect(page.getByRole("heading", { name: "Name your workspace" })).toBeVisible();
  await expectAccessible(page);

  // Attacker-style text must render as inert text (SPEC §12).
  await page.getByLabel("Organisation name").fill(XSS);
  await page.getByRole("button", { name: "Create workspace" }).click();

  // Owners must enrol a second factor before acting.
  await expect(page.getByRole("heading", { name: "Add a second sign-in step" })).toBeVisible();
  await expectAccessible(page);
  await page.getByRole("button", { name: "Set up an authenticator app" }).click();
  const secret = (await page.locator("code").first().textContent())?.trim() ?? "";
  expect(secret).toMatch(/^[A-Z2-7]+=*$/);
  const totp = new OTPAuth.TOTP({ secret: OTPAuth.Secret.fromBase32(secret) });
  await page.getByLabel("Enter the 6-digit code it shows").fill(totp.generate());
  await page.getByRole("button", { name: "Turn on two-factor" }).click();
  await readBackupCodes(page);
  await expectAccessible(page);
  await page.getByRole("button", { name: "I've saved them, continue" }).click();

  await expect(page.getByRole("heading", { name: "Add your first website" })).toBeVisible();
  await expect(page.getByText(XSS)).toBeVisible();
  expect(
    await page.evaluate(() => (window as unknown as { __xss?: number }).__xss),
  ).toBeUndefined();
  await expectAccessible(page);

  await page.getByRole("link", { name: "Add a website" }).first().click();
  await page.getByLabel("Website address").fill(`https://${domain}/`);
  await page.getByRole("button", { name: "Add website" }).click();

  // One question, then one code to copy, then one check.
  await expect(page.getByRole("heading", { name: domain })).toBeVisible();
  await expect(page.getByText("Not verified")).toBeVisible();
  await page.getByText("WordPress", { exact: true }).click();
  await expectAccessible(page);
  const code = await readCode(page);
  const { verifyToken = "", secretKey = "" } = readConnectionCode(code) ?? {};
  expect(secretKey).toMatch(/^sk_live_/);
  const plugin = await page.request.get("/connectors/sitewarden-wordpress.zip");
  expect(plugin.ok()).toBe(true);
  expect((await plugin.body()).subarray(0, 2).toString()).toBe("PK");

  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Not there yet" })).toBeVisible();
  await page.getByText("Prove that it's yours another way").click();
  const txt = (await page.getByText(/^sitewarden-verify=/).textContent())?.trim() ?? "";
  expect(txt).toBe(`sitewarden-verify=${verifyToken}`);
  await expectAccessible(page);
  await page.request.post(`${MOCK}/zones`, { data: { name: domain, records: { TXT: [txt] } } });
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Ownership confirmed" })).toBeVisible();

  // The code lives in this tab only: after a reload nobody can read it again.
  await page.reload();
  await page.getByText("WordPress", { exact: true }).click();
  await expect(page.getByRole("button", { name: "Show my connection code" })).toBeVisible();
  await expect(page.getByText(/sw1\./)).toHaveCount(0);

  await page.getByRole("link", { name: "Overview" }).click();
  await expect(page.getByRole("heading", { name: "Waiting for the first visit" })).toBeVisible();
  await expectAccessible(page);

  // Expert mode reveals machine detail; Simple hides it.
  await page.getByRole("link", { name: "Settings" }).click();
  await expect(page.getByText("domain_ascii")).toHaveCount(0);
  await page.getByText("Expert", { exact: true }).click();
  await expect(page.getByText("domain_ascii")).toBeVisible();

  // Returning on a fresh session demands the second factor.
  await page.context().clearCookies();
  await magicLink(page, email);
  await expect(page.getByRole("heading", { name: "Confirm it's you" })).toBeVisible();
  await page.getByLabel("6-digit code from your authenticator app").fill(totp.generate());
  await page.getByRole("button", { name: "Confirm" }).click();
  await skipPasskeyPrompt(page);
  await expect(page.getByRole("heading", { name: "Your websites" })).toBeVisible();
});

test("signed-out visitors are sent to sign in", async ({ page }) => {
  await page.goto("/o/01890000-0000-7000-8000-000000000000");
  await expect(page).toHaveURL(/\/login$/);
});

test.describe("dark theme", () => {
  test.use({ colorScheme: "dark" });

  test("sign-in page is accessible in dark mode", async ({ page }) => {
    await page.goto("/login");
    await expect(page.getByRole("heading", { name: "Is your website OK?" })).toBeVisible();
    await expectAccessible(page);
  });
});
