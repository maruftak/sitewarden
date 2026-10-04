/**
 * M4 acceptance: an owner adds an email channel, confirms it with the code it
 * received, and an attack sent with our Node SDK produces exactly one alert
 * email within 60 seconds. The owner then blocks the attacker from the
 * incident and can undo it.
 */
import { expect, test, type Page } from "@playwright/test";
import { createMonitor } from "../../packages/sdk-node/src/index.ts";
import {
  expectAccessible,
  lastMail,
  MOCK,
  ownerWithVerifiedSite,
  useOwnIp,
  type Mail,
} from "../helpers.ts";

async function mailTo(page: Page, to: string): Promise<Mail[]> {
  const res = await page.request.get(`${MOCK}/mail/all?to=${encodeURIComponent(to)}`);
  return (await res.json()) as Mail[];
}

test("an attack emails the owner once, within a minute", async ({ page }, info) => {
  test.slow();
  await useOwnIp(page, 6, info.project.name);
  const site = await ownerWithVerifiedSite(page, info.project.name, "alerts");
  const inbox = `alerts-${info.project.name}-${Date.now()}@example.com`;

  await page.goto(`/o/${site.orgId}`);
  await page.getByRole("link", { name: "Alerts and team" }).click();
  await expect(page.getByRole("heading", { name: "No alerts set up yet" })).toBeVisible();
  await expectAccessible(page);
  await page.getByLabel("Email address").fill(inbox);
  await page.getByRole("button", { name: "Send a code" }).click();
  const codeField = page.getByLabel("Code");
  await expect(codeField).toBeVisible();
  const code = (await lastMail(page, inbox)).subject.match(/(\d{6})$/)?.[1] ?? "";
  expect(code).toMatch(/^\d{6}$/);
  await codeField.fill(code);
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByRole("button", { name: /Send a test/ })).toBeVisible();
  await expectAccessible(page);

  const monitor = createMonitor({
    siteKey: site.publicKey,
    secretKey: site.secretKey,
    endpoint: "http://127.0.0.1:8788",
    maxBatch: 100,
  });
  const attacker = { "cf-connecting-ip": "203.0.113.77", "user-agent": "sqlmap/1.8" };
  const started = Date.now();
  for (let i = 0; i < 10; i++) {
    monitor.request(
      { method: "GET", url: `/products?id=${i}' OR '1'='1`, headers: attacker },
      { status: 200, durationMs: 5 },
    );
  }
  await monitor.flush();

  const alerts = async () => (await mailTo(page, inbox)).filter((m) => m.subject.startsWith("["));
  await expect.poll(async () => (await alerts()).length, { timeout: 60_000 }).toBe(1);
  expect(Date.now() - started).toBeLessThan(60_000);
  const [alert] = await alerts();
  expect(alert?.subject).toMatch(/^\[High\] SQL injection attempt from 203\.0\.113\.77/);
  expect(alert?.text).toContain(`/o/${site.orgId}/sites/${site.siteId}/incidents/`);
  expect(alert?.text).toContain("What to do:");

  // Ten attack requests are one incident: by the time it's on screen, still one email.
  const link = alert?.text.match(/http:\/\/localhost:4173(\S+)/)?.[1] ?? "";
  await page.goto(link);
  await expect(
    page.getByRole("heading", { name: /SQL injection attempt from 203\.0\.113\.77/ }),
  ).toBeVisible();
  expect(await alerts()).toHaveLength(1);

  // Block the attacker from the incident, then undo it.
  await page.getByRole("button", { name: "Block this address" }).click();
  await expect(page.getByText(/^Blocked until/)).toBeVisible();
  await expectAccessible(page);
  await page.getByRole("button", { name: /Undo/ }).click();
  await expect(page.getByRole("button", { name: "Block this address" })).toBeVisible();
  await page.getByText("Block it in your own firewall or server instead").click();
  await expect(page.getByText("deny 203.0.113.77;")).toBeVisible();
});
