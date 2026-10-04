/**
 * M2 acceptance: a verified site gets the snippet from the Connect page, a
 * page on that site loads it, and the dashboard turns from "waiting" to real
 * numbers. The customer's site is simulated with Playwright routing; the
 * snippet, its SRI hash, the ingest Worker and the API are all real.
 */
import { expect, test, type Page, type Route } from "@playwright/test";
import * as OTPAuth from "otpauth";
import {
  expectAccessible,
  magicLink,
  MOCK,
  readBackupCodes,
  skipPasskeyPrompt,
  useOwnIp,
} from "../helpers.ts";

/** Forward an intercepted request to the real local server, adding headers Pages would add. */
async function forward(route: Route, extra: Record<string, string> = {}) {
  const res = await route.fetch();
  await route.fulfill({ response: res, headers: { ...res.headers(), ...extra } });
}

async function ownerWithVerifiedSite(page: Page, project: string) {
  const email = `first-${project}-${Date.now()}@example.com`;
  const domain = `shop-${project}-${Date.now()}.example.com`;
  await magicLink(page, email);
  await skipPasskeyPrompt(page);
  await page.getByLabel("Organisation name").fill("First Event Ltd");
  await page.getByRole("button", { name: "Create workspace" }).click();
  await page.getByRole("button", { name: "Set up an authenticator app" }).click();
  const secret = (await page.locator("code").first().textContent())?.trim() ?? "";
  const totp = new OTPAuth.TOTP({ secret: OTPAuth.Secret.fromBase32(secret) });
  await page.getByLabel("Enter the 6-digit code it shows").fill(totp.generate());
  await page.getByRole("button", { name: "Turn on two-factor" }).click();
  await readBackupCodes(page);
  await page.getByRole("button", { name: "I've saved them, continue" }).click();
  await page.getByRole("link", { name: "Add a website" }).first().click();
  await page.getByLabel("Website address").fill(domain);
  await page.getByRole("button", { name: "Add website" }).click();
  await page.getByLabel("I've saved the secret key somewhere safe").check();
  await page.getByRole("button", { name: "Continue" }).click();
  const txt = (await page.locator("code").first().textContent())?.trim() ?? "";
  await page.request.post(`${MOCK}/zones`, { data: { name: domain, records: { TXT: [txt] } } });
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByRole("heading", { name: "Waiting for the first visit" })).toBeVisible();
  return domain;
}

test("snippet from the Connect page brings the first visit into the dashboard", async ({
  page,
  browser,
  browserName,
}, info) => {
  await useOwnIp(page, 4, info.project.name);
  const domain = await ownerWithVerifiedSite(page, info.project.name);

  await page.getByRole("link", { name: "Connect your website" }).click();
  await page.getByText("Something else, or not sure").click();
  const tag = (await page.getByText(/<script async src=/).textContent()) ?? "";
  expect(tag).toMatch(
    /integrity="sha384-[A-Za-z0-9+/=]+" crossorigin="anonymous" data-site="pk_live_/,
  );
  await expectAccessible(page);

  // The customer's website, with the snippet pasted in.
  // A separate visitor with a real-looking screen: headless Linux reports a
  // 0x0 screen, which the snippet rightly treats as automation.
  const visitor = await browser.newContext({
    screen: { width: 1440, height: 900 },
    viewport: { width: 1280, height: 800 },
  });
  const site = await visitor.newPage();
  await site.route(`http://${domain}/**`, (route) =>
    route.fulfill({
      contentType: "text/html",
      body: `<!doctype html><html><head><title>Shop</title>${tag}</head><body>Menu</body></html>`,
    }),
  );
  // Pages serves /s/* with CORS (public/_headers); vite preview doesn't, so add it here.
  await site.route("**/s/v1.js", (route) => forward(route, { "access-control-allow-origin": "*" }));
  // Chromium may block a public page from calling a local address, so its
  // beacon is relayed through Playwright. WebKit's request interception drops
  // beacon bodies, and it has no such block, so its beacon goes direct.
  let beacon = browserName === "webkit" ? 202 : 0;
  if (browserName !== "webkit") {
    await site.route("http://127.0.0.1:8788/v1/collect", async (route) => {
      const res = await route.fetch();
      beacon = res.status();
      await route.fulfill({ response: res });
    });
  }
  // Playwright sets navigator.webdriver, which the snippet rightly reports as
  // automation. Pretend to be a person for this visit.
  await site.addInitScript(() =>
    Object.defineProperty(Navigator.prototype, "webdriver", { get: () => false }),
  );
  await site.goto(`http://${domain}/menu?table=4`);
  await expect.poll(() => beacon, { timeout: 10_000 }).toBe(202);
  await visitor.close();

  // The waiting screen notices on its own (polls every 10 s).
  const sections = page.getByRole("navigation", { name: "Website sections" });
  await sections.getByRole("link", { name: "Overview" }).click();
  await expect(page.getByRole("heading", { name: "Waiting for the first visit" })).toBeHidden({
    timeout: 20_000,
  });
  await expect(page.getByRole("img", { name: /^Traffic\. Page views: 1,/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Top pages" }).getByText("/menu")).toBeVisible();
  await expectAccessible(page);

  await sections.getByRole("link", { name: "Live" }).click();
  await expect(page.getByRole("cell", { name: "/menu" })).toBeVisible();
  await expect(page.getByText("Person", { exact: true }).first()).toBeVisible();
});
