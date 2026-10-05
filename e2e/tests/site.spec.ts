/**
 * M6: the marketing site is static, accessible, and its free tools call the
 * API across origins, showing results as text.
 */
import { expect, test } from "@playwright/test";
import { expectAccessible } from "../helpers.ts";

const SITE = "http://127.0.0.1:4321";

test("home and a free tool work end to end", async ({ page }) => {
  await page.goto(`${SITE}/`);
  await expect(
    page.getByRole("heading", { level: 1, name: "Is my website OK right now?" }),
  ).toBeVisible();
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute("href", `${SITE}/`);
  const ld = JSON.parse(
    (await page.locator('script[type="application/ld+json"]').textContent()) ?? "{}",
  ) as {
    "@graph": { "@type": string }[];
  };
  expect(ld["@graph"].map((n) => n["@type"])).toEqual(
    expect.arrayContaining(["Organization", "WebSite", "SoftwareApplication"]),
  );
  await expectAccessible(page);

  await page.goto(`${SITE}/tools/user-agent-lookup`);
  await page
    .getByLabel("User agent")
    .fill("Mozilla/5.0 (compatible; GPTBot/1.1; +https://openai.com/gptbot)");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByText("This is an AI crawler.")).toBeVisible();
  await expectAccessible(page);
});

test("legal pages say they are drafts; unknown pages are a real 404 page", async ({ page }) => {
  await page.goto(`${SITE}/privacy`);
  await expect(page.getByText("Draft for review.")).toBeVisible();
  await page.goto(`${SITE}/no-such-page`);
  await expect(page.getByRole("heading", { name: "That page isn't here" })).toBeVisible();
});
