/**
 * M4: an owner invites a teammate by email; the teammate signs in from the
 * link with that address and joins with the role they were given.
 */
import { expect, test } from "@playwright/test";
import {
  expectAccessible,
  lastMail,
  magicLink,
  ownerWithVerifiedSite,
  skipPasskeyPrompt,
  useOwnIp,
} from "../helpers.ts";

test("an invited teammate joins from the email link", async ({ page, browser }, info) => {
  test.slow();
  await useOwnIp(page, 7, info.project.name);
  const site = await ownerWithVerifiedSite(page, info.project.name, "team");
  const teammate = `analyst-${info.project.name}-${Date.now()}@example.com`;

  await page.goto(`/o/${site.orgId}/settings`);
  await page.getByRole("tab", { name: "Team" }).click();
  await page.getByLabel("Their email address").fill(teammate);
  await page.getByRole("button", { name: "Send invitation" }).click();
  await expect(page.getByText("Sent. The link works for 7 days.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Waiting to join" })).toBeVisible();
  await expectAccessible(page);

  const invite = (await lastMail(page, teammate)).text.match(
    /http:\/\/localhost:4173(\/invite\/\S+)/,
  )?.[1];
  expect(invite).toBeTruthy();

  // The teammate, in their own browser.
  const context = await browser.newContext();
  const them = await context.newPage();
  await useOwnIp(them, 8, info.project.name);
  await them.goto(invite ?? "");
  await expect(them.getByRole("heading", { name: "You've been invited" })).toBeVisible();
  await expectAccessible(them);
  await them.getByRole("link", { name: "Sign in to accept" }).click();
  await magicLink(them, teammate);
  await skipPasskeyPrompt(them);
  await expect(them.getByRole("heading", { name: "Join team Ltd" })).toBeVisible();
  await expectAccessible(them);
  await them.getByRole("button", { name: "Accept and open team Ltd" }).click();
  await expect(them.getByRole("heading", { name: "Your websites" })).toBeVisible();
  await expect(them.getByText(site.domain)).toBeVisible();
  await context.close();

  await page.reload();
  await page.getByRole("tab", { name: "Team" }).click();
  await expect(page.getByRole("combobox", { name: `Role for ${teammate}` })).toHaveValue("analyst");
  await expect(page.getByRole("heading", { name: "Waiting to join" })).toHaveCount(0);
});
