/**
 * M4 acceptance: an owner adds an email and a Telegram channel, confirms each
 * with the code it received, and a Critical incident (attacks, then a login
 * that may have worked, sent with our Node SDK) reaches both within 60
 * seconds, once each. The owner then blocks the attacker from the incident
 * and can undo it.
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

async function telegramTo(page: Page, chatId: string): Promise<{ text: string }[]> {
  const res = await page.request.get(`${MOCK}/telegram/messages?chat_id=${chatId}`);
  return (await res.json()) as { text: string }[];
}

test("a critical incident reaches email and Telegram once, within a minute", async ({
  page,
}, info) => {
  test.slow();
  await useOwnIp(page, 6, info.project.name);
  const site = await ownerWithVerifiedSite(page, info.project.name, "alerts");
  const inbox = `alerts-${info.project.name}-${Date.now()}@example.com`;
  const chatId = String(400_000 + Math.floor(Math.random() * 100_000));

  await page.goto(`/o/${site.orgId}`);
  await page.getByRole("link", { name: "Alerts and team" }).click();
  await expect(page.getByRole("heading", { name: "No alerts set up yet" })).toBeVisible();
  await expectAccessible(page);

  // Email: the code arrives in the inbox.
  await page.getByLabel("Email address").fill(inbox);
  await page.getByRole("button", { name: "Send a code" }).click();
  await expect(page.getByLabel("Code")).toBeVisible();
  const emailCode = (await lastMail(page, inbox)).subject.match(/(\d{6})$/)?.[1] ?? "";
  await page.getByLabel("Code").fill(emailCode);
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByRole("button", { name: `Send a test to ${inbox}` })).toBeVisible();

  // Telegram: the code arrives in the chat.
  await page.getByLabel("Where").selectOption("telegram");
  await page.getByLabel("Telegram chat id").fill(chatId);
  await page.getByRole("button", { name: "Send a code" }).click();
  await expect(page.getByLabel("Code")).toBeVisible();
  const [codeMessage] = await telegramTo(page, chatId);
  const tgCode = codeMessage?.text.match(/Your code is (\d{6})\./)?.[1] ?? "";
  expect(tgCode).toMatch(/^\d{6}$/);
  await page.getByLabel("Code").fill(tgCode);
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByRole("button", { name: `Send a test to chat ${chatId}` })).toBeVisible();
  await expectAccessible(page);

  // Attacks from one address, then a login from it that may have worked.
  const monitor = createMonitor({
    siteKey: site.publicKey,
    secretKey: site.secretKey,
    endpoint: "http://127.0.0.1:8788",
    maxBatch: 100,
    // One batch: the timed flush must not split the attack from the login.
    flushIntervalMs: 600_000,
  });
  const CLOUDFLARE = { remoteAddress: "104.16.0.1" };
  const attacker = { "cf-connecting-ip": "203.0.113.77", "user-agent": "sqlmap/1.8" };
  for (let i = 0; i < 3; i++) {
    monitor.request(
      { method: "GET", url: `/products?id=${i}' OR '1'='1`, headers: attacker, socket: CLOUDFLARE },
      { status: 200, durationMs: 5 },
    );
  }
  const login = { method: "POST", url: "/login", headers: attacker, socket: CLOUDFLARE };
  for (let i = 0; i < 5; i++) {
    monitor.auth({
      type: "login.failure",
      identifier: `user${i}@shop.example`,
      reason: "bad_password",
      req: login,
    });
  }
  monitor.auth({ type: "login.success", identifier: "owner@shop.example", req: login });
  const started = Date.now();
  await monitor.flush();

  const alerts = async () => (await mailTo(page, inbox)).filter((m) => m.subject.startsWith("["));
  const chats = async () => (await telegramTo(page, chatId)).filter((m) => m.text.startsWith("["));
  await expect.poll(async () => (await alerts()).length, { timeout: 60_000 }).toBe(1);
  await expect.poll(async () => (await chats()).length, { timeout: 60_000 }).toBe(1);
  expect(Date.now() - started).toBeLessThan(60_000);
  const [alert] = await alerts();
  const [chat] = await chats();
  expect(alert?.subject).toMatch(/^\[Critical\] /);
  expect(chat?.text).toMatch(/^\[Critical\] /);
  expect(alert?.text).toContain("This may have worked. Act on it now.");
  expect(alert?.text).toContain(`/o/${site.orgId}/sites/${site.siteId}/incidents/`);

  // By the time the incident is on screen there is still one message on each.
  const link = alert?.text.match(/http:\/\/localhost:4173(\S+)/)?.[1] ?? "";
  await page.goto(link);
  await expect(page.getByRole("alert").filter({ hasText: "This may have worked" })).toBeVisible();
  expect(await alerts()).toHaveLength(1);
  expect(await chats()).toHaveLength(1);

  // Block the attacker from the incident, then undo it.
  await page.getByRole("button", { name: "Block this address" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Blocked until" })).toBeVisible();
  await expectAccessible(page);
  await page.getByRole("button", { name: /^Undo/ }).click();
  await expect(page.getByRole("button", { name: "Block this address" })).toBeVisible();
  await page.getByText("Block it in your own firewall or server instead").click();
  await expect(page.getByText("deny 203.0.113.77;")).toBeVisible();
});
