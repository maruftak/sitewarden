/** Visual review captures. Run with SCREENS=1; skipped in normal runs. */
import { test } from "@playwright/test";

test.skip(!process.env.SCREENS, "set SCREENS=1 to capture");

for (const scheme of ["light", "dark"] as const) {
  test(`login ${scheme}`, async ({ page }, info) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto("/login");
    await page.evaluate(() => Promise.all(document.getAnimations().map((a) => a.finished)));
    await page.screenshot({
      path: `screens/${info.project.name}-login-${scheme}.png`,
      fullPage: true,
    });
  });
}
