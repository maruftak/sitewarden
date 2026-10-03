/**
 * Passkey-first sign-in with Chromium's virtual authenticator: enrol from the
 * one-time prompt, then sign in with the passkey alone (no email, no step-up).
 */
import { expect, test, type Page } from "@playwright/test";
import { magicLink, readBackupCodes, useOwnIp } from "../helpers.ts";

test.beforeEach(({ browserName }, info) => {
  // One desktop Chromium run is enough; Pixel 7 is Chromium too.
  test.skip(
    browserName !== "chromium" || info.project.name !== "chromium",
    "WebAuthn virtual authenticators are a Chromium DevTools feature",
  );
});

async function virtualAuthenticator(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return {
    credentials: async () =>
      (await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials,
  };
}

test("enrol a passkey from the prompt, then sign in with it alone", async ({ page }, info) => {
  await useOwnIp(page, 1, info.project.name);
  const authenticator = await virtualAuthenticator(page);
  // Record how the page asks for credentials, to prove autofill (conditional) is requested.
  // localStorage "noAutofill" simulates a browser without passkey autofill.
  await page.addInitScript(() => {
    const w = window as unknown as { __mediations: string[] };
    w.__mediations = [];
    const get = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = (opts?: CredentialRequestOptions) => {
      w.__mediations.push(String(opts?.mediation ?? "optional"));
      return get(opts);
    };
    if (localStorage.getItem("noAutofill")) {
      PublicKeyCredential.isConditionalMediationAvailable = () => Promise.resolve(false);
    }
  });
  const email = `passkey-${Date.now()}@example.com`;

  await magicLink(page, email);
  await expect(
    page.getByRole("heading", { name: "Add a passkey so you don't need email next time" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await readBackupCodes(page);
  await page.getByRole("button", { name: "I've saved them, continue" }).click();
  await expect(page.getByRole("heading", { name: "Name your workspace" })).toBeVisible();
  expect(await authenticator.credentials()).toHaveLength(1);

  // Passkey owners already have a strong factor: no forced 2FA setup.
  await page.getByLabel("Organisation name").fill("Passkey Bakery");
  await page.getByRole("button", { name: "Create workspace" }).click();
  await expect(page.getByRole("heading", { name: "Add your first website" })).toBeVisible();

  const mediations = () =>
    page.evaluate(() => (window as unknown as { __mediations: string[] }).__mediations);

  // 1. Autofill: the email field offers the saved passkey and signs straight in.
  await page.context().clearCookies();
  await page.goto("/login");
  await expect(page.getByLabel("Email address")).toHaveAttribute(
    "autocomplete",
    "username webauthn",
  );
  await expect(page.getByRole("heading", { name: "Add your first website" })).toBeVisible();
  expect(await mediations()).toContain("conditional");

  // 2. The passkey button, in a browser without autofill.
  await page.evaluate(() => localStorage.setItem("noAutofill", "1"));
  await page.context().clearCookies();
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "Is your website OK?" })).toBeVisible();
  expect(await mediations()).not.toContain("conditional");
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();

  // No email, no second-factor step, no "add a passkey" prompt.
  await expect(page.getByRole("heading", { name: "Add your first website" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Confirm it's you" })).toHaveCount(0);
  expect(await mediations()).toContain("optional");
});
