import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";
import * as OTPAuth from "otpauth";
import { readConnectionCode } from "@soc/shared";

export const MOCK = "http://127.0.0.1:8025";

export interface Mail {
  to: string;
  subject: string;
  text: string;
}

export async function lastMail(page: Page, to: string): Promise<Mail> {
  const res = await page.request.get(`${MOCK}/mail/last?to=${encodeURIComponent(to)}`);
  expect(res.ok()).toBe(true);
  return (await res.json()) as Mail;
}

/** Requests a magic link through the UI and opens it. */
export async function magicLink(page: Page, email: string): Promise<void> {
  await page.goto("/login");
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: "Email me a sign-in link" }).click();
  await expect(page.getByRole("heading", { name: "We sent you a sign-in link" })).toBeVisible();
  const { text } = await lastMail(page, email);
  const link = text.match(/https?:\/\/\S+/)?.[0];
  expect(link).toBeTruthy();
  await page.goto(link ?? "");
}

/**
 * Handles the once-per-session "add a passkey" prompt. Browsers without
 * WebAuthn (e.g. Playwright's Linux WebKit) must never see it.
 */
export async function skipPasskeyPrompt(page: Page): Promise<void> {
  const heading = page.getByRole("heading", {
    name: "Add a passkey so you don't need email next time",
  });
  // Same rule as passkeysSupported() in apps/dashboard/src/lib/passkeys.ts.
  const supported = await page.evaluate(
    () => "PublicKeyCredential" in window && typeof navigator.credentials?.get === "function",
  );
  if (!supported) {
    await expect(page.locator("main h1")).toBeVisible();
    await expect(heading).toHaveCount(0);
    return;
  }
  await expect(heading).toBeVisible();
  await page.getByRole("button", { name: "Skip for now" }).click();
  await expect(heading).toBeHidden();
}

export async function expectAccessible(page: Page): Promise<void> {
  // Measure the settled page, not a frame of the entrance animation.
  // Infinite animations (a "waiting" pulse) never finish, so skip them; a
  // transition cancelled by a re-render rejects, which is fine too.
  await page.evaluate(() =>
    Promise.allSettled(
      document
        .getAnimations()
        .filter((a) => a.effect?.getTiming().iterations !== Infinity)
        .map((a) => a.finished),
    ),
  );
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag22aa"])
    .analyze();
  const serious = results.violations.filter(
    (v) => v.impact === "serious" || v.impact === "critical",
  );
  expect(
    serious.map(
      (v) =>
        `${v.id}: ${v.nodes.map((n) => `${n.target.join(" ")} ${n.failureSummary ?? ""}`).join(" | ")}`,
    ),
  ).toEqual([]);
}

/** Reads the backup codes shown on the "Save your backup codes" step. */
export async function readBackupCodes(page: Page): Promise<string[]> {
  await expect(page.getByRole("heading", { name: "Save your backup codes" })).toBeVisible();
  const text = (await page.locator("code").first().textContent()) ?? "";
  const codes = text.split(/\s+/).filter(Boolean);
  expect(codes).toHaveLength(10);
  return codes;
}

/** The connection code on a Connect page, which hides it until asked. */
export async function readCode(page: Page): Promise<string> {
  await page.getByRole("button", { name: "Show Connection code" }).click();
  return (await page.getByText(/^sw1\./).textContent())?.trim() ?? "";
}

const PROJECT_OCTET: Record<string, number> = { chromium: 1, firefox: 2, webkit: 3, mobile: 4 };

/**
 * Gives a spec its own client IP (documentation range) so per-IP auth rate
 * limits don't couple unrelated specs. Local only: Cloudflare overwrites
 * CF-Connecting-IP in front of deployed Workers.
 */
export async function useOwnIp(page: Page, spec: number, project: string): Promise<void> {
  await page.setExtraHTTPHeaders({
    "cf-connecting-ip": `198.51.100.${spec * 10 + (PROJECT_OCTET[project] ?? 9)}`,
  });
}

export interface VerifiedSite {
  domain: string;
  orgId: string;
  siteId: string;
  publicKey: string;
  secretKey: string;
}

/** Signs up, secures the account with TOTP, adds a site and verifies it by DNS. */
export async function ownerWithVerifiedSite(
  page: Page,
  project: string,
  tag = "first",
): Promise<VerifiedSite> {
  const email = `${tag}-${project}-${Date.now()}@example.com`;
  const domain = `${tag}-${project}-${Date.now()}.example.com`;
  await magicLink(page, email);
  await skipPasskeyPrompt(page);
  await page.getByLabel("Organisation name").fill(`${tag} Ltd`);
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
  await page.getByText("WordPress", { exact: true }).click();
  const code = await readCode(page);
  const secretKey = readConnectionCode(code)?.secretKey ?? "";
  await page.getByText("Prove that it's yours another way").click();
  const txt = (await page.getByText(/^sitewarden-verify=/).textContent())?.trim() ?? "";
  await page.request.post(`${MOCK}/zones`, { data: { name: domain, records: { TXT: [txt] } } });
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Ownership confirmed" })).toBeVisible();
  await page.getByRole("link", { name: "Overview" }).click();
  await expect(page.getByRole("heading", { name: "Waiting for the first visit" })).toBeVisible();
  const [, orgId = "", siteId = ""] =
    new URL(page.url()).pathname.match(/^\/o\/([^/]+)\/sites\/([^/]+)/) ?? [];
  const res = await page.request.get(`/api/orgs/${orgId}/sites/${siteId}`);
  const { site } = (await res.json()) as { site: { publicKey: string } };
  return { domain, orgId, siteId, publicKey: site.publicKey, secretKey };
}
