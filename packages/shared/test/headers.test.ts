import { expect, test } from "vitest";
import { securityHeaders } from "../src/headers.ts";

test.each(["api", "ingest"] as const)("%s profile carries the SPEC §12 baseline", (profile) => {
  const h = securityHeaders(profile);
  expect(h["Strict-Transport-Security"]).toContain("preload");
  expect(h["Content-Security-Policy"]).toContain("frame-ancestors 'none'");
  expect(h["X-Content-Type-Options"]).toBe("nosniff");
  expect(h["X-Robots-Tag"]).toContain("noindex");
  expect(h["Referrer-Policy"]).toBe("strict-origin-when-cross-origin");
});

test("only ingest allows cross-origin resource loads", () => {
  expect(securityHeaders("api")["Cross-Origin-Resource-Policy"]).toBe("same-origin");
  expect(securityHeaders("ingest")["Cross-Origin-Resource-Policy"]).toBe("cross-origin");
});
