/**
 * M1 acceptance: sign up -> create org -> enrol 2FA -> add site -> verify,
 * end to end in a real browser against the real API Worker. Also proves
 * attacker-style text renders inert and key pages pass axe.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import * as OTPAuth from "otpauth";

const MOCK = "http://127.0.0.1:8025";
const XSS = `<img src=x onerror="window.__xss=1">Café "Bistro"`;

async function magicLink(page: Page, email: string): Promise<void> {
  await page.goto("/login");
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: "Email me a sign-in link" }).click();
  await expect(page.getByRole("heading", { name: "We sent you a sign-in link" })).toBeVisible();
  const res = await page.request.get(`${MOCK}/mail/last?to=${encodeURIComponent(email)}`);
  expect(res.ok()).toBe(true);
  const { text } = (await res.json()) as { text: string };
  const link = text.match(/https?:\/\/\S+/)?.[0];
  expect(link).toBeTruthy();
  await page.goto(link ?? "");
}

async function expectAccessible(page: Page): Promise<void> {
  // Measure the settled page, not a frame of the entrance animation.
  await page.evaluate(() => Promise.all(document.getAnimations().map((a) => a.finished)));
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag22aa"])
    .analyze();
  const serious = results.violations.filter(
    (v) => v.impact === "serious" || v.impact === "critical",
  );
  expect(
    serious.map(
      (v) =>
        `${v.id}: ${v.nodes.map((n) => `${n.target.join(" ")} ${n.failureSummary ?? ""}`).join(" | ")}`,
    ),
  ).toEqual([]);
}

test("new owner signs up, secures the account, adds and verifies a site", async ({
  page,
}, info) => {
  const email = `owner-${info.project.name}-${Date.now()}@example.com`;
  const domain = `site-${info.project.name}-${Date.now()}.example.com`;
  page.on("dialog", (d) => void d.dismiss());

  await page.goto("/login");
  await expectAccessible(page);

  await magicLink(page, email);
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
  await expect(page.getByRole("heading", { name: "Save your backup codes" })).toBeVisible();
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

  await expect(page.getByRole("heading", { name: "Save your secret key" })).toBeVisible();
  const secretKey = await page.locator("code").first().textContent();
  expect(secretKey).toMatch(/^sk_live_/);
  await page.getByLabel("I've saved the secret key somewhere safe").check();
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page.getByRole("heading", { name: "Confirm you own it" })).toBeVisible();
  await expectAccessible(page);
  const txt = (await page.locator("code").first().textContent())?.trim() ?? "";
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Not found yet" })).toBeVisible();

  await page.request.post(`${MOCK}/zones`, { data: { name: domain, records: { TXT: [txt] } } });
  await page.getByRole("button", { name: "Check now" }).click();

  await expect(page.getByRole("heading", { name: domain })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "Ownership confirmed" })).toBeVisible();
  await expect(page.getByText(secretKey ?? "")).toHaveCount(0);
  await expectAccessible(page);

  // Expert mode reveals machine detail; Simple hides it.
  await page.getByText("Expert", { exact: true }).click();
  await expect(page.getByText("domain_ascii")).toBeVisible();

  // Returning on a fresh session demands the second factor.
  await page.context().clearCookies();
  await magicLink(page, email);
  await expect(page.getByRole("heading", { name: "Confirm it's you" })).toBeVisible();
  await page.getByLabel("6-digit code from your authenticator app").fill(totp.generate());
  await page.getByRole("button", { name: "Confirm" }).click();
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
