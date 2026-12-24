/**
 * M2 acceptance: a verified site gets the snippet from the Connect page, a
 * page on that site loads it, and the dashboard turns from "waiting" to real
 * numbers. The customer's site is simulated with Playwright routing; the
 * snippet, its SRI hash, the ingest Worker and the API are all real.
 */
import { expect, test, type Route } from "@playwright/test";
import { expectAccessible, ownerWithVerifiedSite, useOwnIp } from "../helpers.ts";

/** Forward an intercepted request to the real local server, adding headers Pages would add. */
async function forward(route: Route, extra: Record<string, string> = {}) {
  const res = await route.fetch();
  await route.fulfill({ response: res, headers: { ...res.headers(), ...extra } });
}

test("snippet from the Connect page brings the first visit into the dashboard", async ({
  page,
  browser,
  browserName,
}, info) => {
  // Full onboarding plus the waiting screen's 10 s poll; WebKit needs the room.
  test.slow();
  await useOwnIp(page, 4, info.project.name);
  const { domain } = await ownerWithVerifiedSite(page, info.project.name);

  await page.getByRole("link", { name: "Connect your website" }).click();
  await page.getByText("Something else, or not sure").click();
  const tag = (await page.getByText(/<script async src=/).textContent()) ?? "";
  expect(tag).toMatch(/^<meta name="sitewarden-verify" content="[0-9a-f]+">\n<script /);
  expect(tag).toMatch(
    /integrity="sha384-[A-Za-z0-9+/=]+" crossorigin="anonymous" data-site="pk_live_/,
  );
  await expectAccessible(page);

  // The customer's website, with the snippet pasted in.
  // A separate visitor with a real-looking screen size.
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
  await expectAccessible(page);

  await sections.getByRole("link", { name: "Live" }).click();
  await expect(page.getByRole("cell", { name: "/menu" })).toBeVisible();
  // Person or bot depends on the network the test runs from: wrangler dev
  // attaches the machine's real ASN, and CI runners sit on a cloud network.
});
