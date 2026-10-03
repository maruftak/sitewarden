/** Google and GitHub buttons send the browser to the provider with our callback. */
import { expect, test } from "@playwright/test";
import { expectAccessible, useOwnIp } from "../helpers.ts";

const PROVIDERS = [
  {
    name: "Google",
    id: "google",
    authorize: "https://accounts.google.com/o/oauth2/v2/auth",
    clientId: "e2e-google-client",
  },
  {
    name: "GitHub",
    id: "github",
    authorize: "https://github.com/login/oauth/authorize",
    clientId: "e2e-github-client",
  },
] as const;

for (const p of PROVIDERS) {
  test(`${p.name} button redirects to the provider with the right callback`, async ({
    page,
  }, info) => {
    await useOwnIp(page, 3, info.project.name);
    let seen: URL | null = null;
    // Never leave the machine: answer the provider's page locally.
    await page.route(`${p.authorize}**`, async (route) => {
      seen = new URL(route.request().url());
      await route.fulfill({ status: 200, contentType: "text/plain", body: "provider" });
    });
    await page.goto("/login");
    await page.getByRole("button", { name: `Continue with ${p.name}` }).click();
    await expect.poll(() => seen?.toString() ?? "").toContain(p.authorize);

    const q = (seen as URL | null)?.searchParams;
    expect(q?.get("redirect_uri")).toBe(`http://localhost:4173/api/auth/callback/${p.id}`);
    expect(q?.get("client_id")).toBe(p.clientId);
    expect(q?.get("response_type")).toBe("code");
    expect(q?.get("state")).toBeTruthy();
    expect(q?.get("code_challenge_method")).toBe("S256");
  });
}

test("provider errors come back as plain English on the sign-in page", async ({ page }) => {
  await page.goto("/login?error=email_not_verified");
  await expect(page.getByRole("alert")).toContainText("hasn't verified that email address");
  await expectAccessible(page);
});

test("passkey comes first on the sign-in page", async ({ page }) => {
  await page.goto("/login");
  const buttons = page.getByRole("button");
  await expect(buttons.first()).toHaveText("Sign in with a passkey");
  await expect(page.getByRole("button", { name: "Continue with Google" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue with GitHub" })).toBeVisible();
});
