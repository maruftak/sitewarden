/**
 * M3 acceptance: signed server events (sent with our own Node SDK) become
 * incidents with plain-English explanations, and attacker-controlled text
 * renders as inert text (SPEC §12: stored XSS via logs is threat #1).
 */
import { expect, test } from "@playwright/test";
import { createMonitor } from "../../packages/sdk-node/src/index.ts";
import { expectAccessible, ownerWithVerifiedSite, useOwnIp } from "../helpers.ts";

const XSS_UA = `<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>`;

test("an attack becomes an incident and its payloads stay inert", async ({ page }, info) => {
  test.slow();
  await useOwnIp(page, 5, info.project.name);
  const site = await ownerWithVerifiedSite(page, info.project.name, "attack");

  const monitor = createMonitor({
    siteKey: site.publicKey,
    secretKey: site.secretKey,
    endpoint: "http://127.0.0.1:8788",
    maxBatch: 100,
  });
  // A real app behind Cloudflare: the peer is a Cloudflare address, so the SDK
  // trusts cf-connecting-ip (it never trusts that header from an unknown peer).
  const CLOUDFLARE = { remoteAddress: "104.16.0.1" };
  const attacker = { "cf-connecting-ip": "203.0.113.66", "user-agent": XSS_UA };
  for (let i = 0; i < 40; i++) {
    monitor.request(
      { method: "GET", url: `/products?id=${i}' OR '1'='1`, headers: attacker, socket: CLOUDFLARE },
      { status: 200, durationMs: 12 },
    );
  }
  for (let i = 0; i < 12; i++) {
    monitor.auth({
      type: "login.failure",
      identifier: "owner@shop.example",
      reason: "bad_password",
      req: {
        method: "POST",
        url: "/login",
        headers: { "cf-connecting-ip": "198.51.100.23", "user-agent": "curl/8.5" },
        socket: CLOUDFLARE,
      },
    });
  }
  await monitor.flush();
  expect(monitor.stats()).toMatchObject({ sent: 52, dropped: 0 });

  // 52 events reach the site monitor in one batch, which flushes at once.
  const sections = page.getByRole("navigation", { name: "Website sections" });
  await sections.getByRole("link", { name: "Incidents" }).click();
  const sqli = page.getByRole("link", { name: /SQL injection attempt from 203\.0\.113\.66/ });
  await expect(async () => {
    await page.reload();
    await expect(sqli).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 30_000 });
  await expect(page.getByRole("link", { name: /Brute force on one account/ })).toBeVisible();
  await expectAccessible(page);

  await sqli.click();
  await expect(
    page.getByRole("heading", { name: /SQL injection attempt from 203\.0\.113\.66/ }),
  ).toBeVisible();
  await expect(page.getByText("Someone sent database commands in a web address")).toBeVisible();
  await expect(page.getByRole("heading", { name: "What to do" })).toBeVisible();
  await expectAccessible(page);

  // Expert mode shows the raw user agent: as text, never as markup.
  await page.getByRole("group", { name: "Detail level" }).getByText("Expert").click();
  await expect(page.getByText(XSS_UA).first()).toBeVisible();
  expect(
    await page.evaluate(() => (window as unknown as { __xss?: number }).__xss),
  ).toBeUndefined();
  expect(await page.locator("main img[src='x']").count()).toBe(0);

  // Acknowledge, then the overview reflects it.
  await page.getByRole("button", { name: "I'm looking into it" }).click();
  await expect(page.getByText("Looking into it")).toBeVisible();
  await page.getByRole("link", { name: "Everything 203.0.113.66 did across your sites" }).click();
  await expect(page.getByRole("heading", { name: "203.0.113.66" })).toBeVisible();
  await expect(page.getByText(XSS_UA)).toHaveCount(0);
  expect(
    await page.evaluate(() => (window as unknown as { __xss?: number }).__xss),
  ).toBeUndefined();
});
