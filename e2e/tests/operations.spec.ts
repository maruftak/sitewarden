/**
 * M5: the uptime, scan and report pages teach until data arrives, "scan now"
 * is queued, and an owner can export and delete their workspace and then
 * their account.
 */
import { expect, test } from "@playwright/test";
import { expectAccessible, ownerWithVerifiedSite, useOwnIp } from "../helpers.ts";

test("health pages, reports, and leaving with your data", async ({ page }, info) => {
  test.slow();
  await useOwnIp(page, 9, info.project.name);
  const site = await ownerWithVerifiedSite(page, info.project.name, "ops");
  const sections = page.getByRole("navigation", { name: "Website sections" });

  await sections.getByRole("link", { name: "Uptime" }).click();
  await expect(page.getByRole("heading", { name: "The first check is on its way" })).toBeVisible();
  await expectAccessible(page);

  await sections.getByRole("link", { name: "Scan" }).click();
  await expect(page.getByRole("heading", { name: "No scan yet" })).toBeVisible();
  await page.getByRole("button", { name: "Scan now" }).click();
  await expect(page.getByText("Usually done within a minute or two.")).toBeVisible();
  await expectAccessible(page);

  await page.goto(`/o/${site.orgId}/reports`);
  await expect(page.getByRole("heading", { name: "Nothing to report yet" })).toBeVisible();
  await expectAccessible(page);

  // Rename, then delete the workspace.
  await page.goto(`/o/${site.orgId}/settings`);
  await page.getByRole("tab", { name: "Workspace" }).click();
  await page.getByLabel("Name", { exact: true }).fill("Ops Renamed");
  await page.getByLabel("Email the owners a weekly report every Monday").uncheck();
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved")).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download workspace data" }).click();
  expect((await download).suggestedFilename()).toMatch(/^workspace-.*\.json$/);
  await expectAccessible(page);
  const confirm = page.getByLabel('Type the workspace\'s name, "Ops Renamed", to confirm');
  await confirm.fill("Ops Renamed");
  await page.getByRole("button", { name: "Delete workspace" }).click();
  await expect(page.getByRole("heading", { name: "Name your workspace" })).toBeVisible();

  // Then the account itself.
  await page.getByRole("link", { name: "Account" }).click();
  await expect(page.getByRole("link", { name: "Download my data" })).toBeVisible();
  await expectAccessible(page);
  await page.getByLabel('Type "delete my account" to confirm').fill("delete my account");
  // From the keyboard (Pixel emulation reports the tap as landing on the panel).
  await page.getByRole("button", { name: "Delete my account" }).press("Enter");
  await expect(page).toHaveURL(/\/login$/);
});
