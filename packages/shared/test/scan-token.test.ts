import { expect, test } from "vitest";
import { isOwnScan, SCAN_PARAM, scanToken } from "../src/scan-token.ts";

const DAY = 86_400_000;
const now = 1_800_000_000_000;
const secret = "s".repeat(32);

test("a mark is good for its own site, today and tomorrow", async () => {
  const q = `${SCAN_PARAM}=${await scanToken(secret, "site-a", now)}`;
  expect(await isOwnScan(secret, "site-a", q, now)).toBe(true);
  expect(await isOwnScan(secret, "site-a", `?x=1&${q}&y=2`, now + DAY)).toBe(true);
  expect(await isOwnScan(secret, "site-a", q, now + 2 * DAY)).toBe(false);
  expect(await isOwnScan(secret, "site-b", q, now)).toBe(false);
  expect(await isOwnScan("t".repeat(32), "site-a", q, now)).toBe(false);
});

test("anything else isn't one", async () => {
  for (const q of [undefined, "", "a=1", `${SCAN_PARAM}=`, `${SCAN_PARAM}=${"0".repeat(24)}`])
    expect(await isOwnScan(secret, "site-a", q, now)).toBe(false);
});
